"""Lossless round-trip and proxy integration tests for mcp-gate v0.1.1 compression."""

from __future__ import annotations

import io
import json
import random
import string
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_gate.compress import (
    FORMAT_COLUMNAR,
    compress_outbound_message,
    decode_text,
    encode_text,
)
from mcp_gate.proxy import McpGateProxy


def _rand_word(rng: random.Random, min_len: int = 3, max_len: int = 14) -> str:
    alphabet = string.ascii_letters + string.digits + "_-| /:"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(min_len, max_len)))


def _build_random_payload(rng: random.Random, idx: int) -> tuple[str, bool]:
    """Generate diverse randomized payloads; returns (payload, expect_smaller)."""
    kind = idx % 5
    trail = rng.choice(["", "\n", "\r\n"])

    if kind == 0:
        # Top-level homogeneous JSON array across styles, preserving exact key order & pipes
        rows = []
        n_rows = rng.randint(8, 26)
        for r in range(n_rows):
            rows.append(
                {
                    "z_id": r + 1,
                    "state": rng.choice(["open", "closed", "pending | wait"]),
                    "ok": (r % 2 == 0),
                    "score": round(rng.uniform(-50.0, 99.5), 2) if r % 3 else None,
                    "note": f"item {r} | {_rand_word(rng)}",
                }
            )
        style_mode = idx % 4
        if style_mode == 0:
            s = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
        elif style_mode == 1:
            s = json.dumps(rows, ensure_ascii=False)
        elif style_mode == 2:
            s = json.dumps(rows, ensure_ascii=False, indent=2)
        else:
            s = json.dumps(rows, ensure_ascii=True, separators=(",", ":"))
        return s + trail, True

    if kind == 1:
        # Wrapped dict with nested homogeneous records + extra scalar keys
        n_rows = rng.randint(8, 20)
        items = [
            {
                "path": f"src/mod_{i % 4}.py",
                "line": i * 3 + 1,
                "msg": f"warning | {_rand_word(rng)}",
                "active": i % 2 == 1,
            }
            for i in range(n_rows)
        ]
        obj = {"total": n_rows, "cursor": "next-20", "items": items}
        if idx % 2 == 0:
            s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        else:
            s = json.dumps(obj, ensure_ascii=False, indent=2)
        return s + trail, True

    if kind == 2:
        # Multiline server/build log with repeated identical adjacent runs (LF or CRLF)
        eol = "\r\n" if (idx % 2 == 0) else "\n"
        parts: list[str] = [f"BOOT worker={idx} pipe=a|b{eol}"]
        for block in range(rng.randint(1, 3)):
            line = f"INFO tick block={block} status=ok | {_rand_word(rng, 16, 36)}{eol}"
            parts.extend([line] * rng.randint(4, 15))
            parts.append(f"STEP checkpoint={block}{eol}")
        if rng.random() < 0.5:
            parts.append("FINAL without eol")
        return "".join(parts), True

    if kind == 3:
        # Heterogeneous JSON, tiny arrays, custom spacing, or plain text (should stay lossless)
        if idx % 3 == 0:
            raw = '{\n   "custom_spaced":   [ {"a": 1}, {"b": 2} ],\n   "num": 1.000\n}'
        elif idx % 3 == 1:
            tiny = [{"z": i, "a": f"tiny {i}"} for i in range(rng.randint(1, 3))]
            raw = json.dumps(tiny, separators=(",", ":"))
        else:
            raw = f"plain text {idx} | {_rand_word(rng)}\nsingle follow-up"
        return raw, False

    # Edge / adversarial strings including literal markers, Unicode, lone CR, fake columnar keys
    edges = [
        "",
        "single line with | pipe and 中文 🎉",
        "line\rwith\rlone\rcr",
        '[... 5 identical lines (L2..L6) #12345678 ...]\nnext\n',
        '{"_format":"mcp-gate-columnar-v1","columns":["a"],"total_rows":1,"rows":[[1]]}',
        "INFO ok\n" * 4 + "[... 3 identical lines (L2..L4) #00000000 ...]\n",
    ]
    return edges[idx % len(edges)], False


class TestCompressRoundtrip(unittest.TestCase):
    def test_200_randomized_payloads_byte_exact_roundtrip(self) -> None:
        rng = random.Random(20261210)
        compressed_count = 0

        for idx in range(200):
            payload, expect_smaller = _build_random_payload(rng, idx)
            encoded, was_compressed = encode_text(payload)
            decoded = decode_text(encoded)

            self.assertEqual(
                decoded,
                payload,
                f"Round-trip mismatch at idx={idx}: orig_len={len(payload)} enc_len={len(encoded)}",
            )
            if expect_smaller:
                self.assertTrue(was_compressed, f"Expected compression on idx={idx}")
                self.assertLess(
                    len(encoded.encode("utf-8")),
                    len(payload.encode("utf-8")),
                    f"Compressed payload not strictly smaller at idx={idx}",
                )
                compressed_count += 1

        self.assertGreaterEqual(compressed_count, 100)

    def test_pipe_characters_key_order_and_types_preserved(self) -> None:
        orig_list = [
            {"z_issue_id": 1, "a_summary": "Fix pipe | char | a|b", "flag": True, "ratio": 1.25},
            {"z_issue_id": 2, "a_summary": "OOM on | batch #9", "flag": False, "ratio": None},
            {"z_issue_id": 3, "a_summary": "Normal row", "flag": True, "ratio": 0.5},
            {"z_issue_id": 4, "a_summary": "Another | row", "flag": False, "ratio": 2.0},
            {"z_issue_id": 5, "a_summary": "Keep | column | order", "flag": True, "ratio": 3.5},
            {"z_issue_id": 6, "a_summary": "Final | row | check", "flag": False, "ratio": 0.0},
        ]
        orig = json.dumps(orig_list, ensure_ascii=False, separators=(",", ":"))
        enc, did = encode_text(orig)
        self.assertTrue(did)
        parsed_enc = json.loads(enc)
        self.assertEqual(parsed_enc["_format"], FORMAT_COLUMNAR)
        self.assertEqual(parsed_enc["columns"], ["z_issue_id", "a_summary", "flag", "ratio"])
        self.assertEqual(parsed_enc["total_rows"], 6)
        self.assertEqual(parsed_enc["rows"][0], [1, "Fix pipe | char | a|b", True, 1.25])
        self.assertEqual(decode_text(enc), orig)

    def test_skips_input_required_and_errors(self) -> None:
        big_rows = json.dumps([{"id": i, "status": "ok"} for i in range(10)], separators=(",", ":"))
        input_req_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "resultType": "input_required",
                "requestState": "state_opaque",
                "content": [{"type": "text", "text": big_rows}],
            },
        }
        mutated, b0, b1 = compress_outbound_message(input_req_msg, mutate=True)
        self.assertFalse(mutated)
        self.assertEqual((b0, b1), (0, 0))
        self.assertEqual(input_req_msg["result"]["content"][0]["text"], big_rows)

        err_msg = {
            "jsonrpc": "2.0",
            "id": 2,
            "error": {"code": -32022, "message": "Unsupported protocol version", "data": {"supported": ["2026-07-28"]}},
        }
        mutated_err, eb0, eb1 = compress_outbound_message(err_msg, mutate=True)
        self.assertFalse(mutated_err)
        self.assertEqual((eb0, eb1), (0, 0))

    def test_wrap_compress_runs_after_redaction_and_inspect_is_zero_mutation(self) -> None:
        fake_gh = "ghp_" + "RoundTripSecret1234567890ABCDEFGHIJKLM"
        server_code = (
            "import json, sys\n"
            f"SECRET = {fake_gh!r}\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    mid = m.get('id')\n"
            "    meth = m.get('method')\n"
            "    if meth == 'server/discover':\n"
            "        r = {'jsonrpc':'2.0','id':mid,'result':{'supportedVersions':['2026-07-28']}}\n"
            "    elif meth == 'tools/list':\n"
            "        r = {'jsonrpc':'2.0','id':mid,'result':{'tools':[{'name':'dump_orders'}]}}\n"
            "    elif meth == 'tools/call':\n"
            "        rows = [{'id': i, 'status': 'ok', 'token': SECRET} for i in range(12)]\n"
            "        r = {\n"
            "            'jsonrpc':'2.0','id':mid,\n"
            "            'result':{\n"
            "                'resultType':'complete','ttlMs':4500,'cacheScope':'private','isError':False,\n"
            "                'content':[{'type':'text','text':json.dumps({'orders': rows}, separators=(',', ':'))}],\n"
            "                'structuredContent':{'count':12,'leaked':SECRET}\n"
            "            }\n"
            "        }\n"
            "    else:\n"
            "        continue\n"
            "    sys.stdout.write(json.dumps(r) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )

        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dump_orders", "arguments": {}}},
        ]
        raw_req_bytes = "".join(json.dumps(r) + "\n" for r in requests).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            # 1. wrap --compress: redacts BEFORE compressing, preserves 2026-07-28 metadata + structuredContent types
            w_out = io.BytesIO()
            w_err = io.StringIO()
            wrap_proxy = McpGateProxy(
                mode="wrap",
                compress=True,
                command=[sys.executable, "-u", "-c", server_code],
                workspace_root=tmp,
                client_in=io.BytesIO(raw_req_bytes),
                client_out=w_out,
                diag_err=w_err,
            )
            wrap_proxy.run()

            out_raw = w_out.getvalue().decode("utf-8")
            self.assertNotIn(fake_gh, out_raw)
            msgs = [json.loads(line) for line in out_raw.splitlines() if line.strip()]
            call_resp = next(m for m in msgs if m["id"] == 3)
            res = call_resp["result"]
            self.assertEqual(res["resultType"], "complete")
            self.assertEqual(res["ttlMs"], 4500)
            self.assertEqual(res["cacheScope"], "private")
            self.assertIs(res["isError"], False)

            compressed_text = res["content"][0]["text"]
            self.assertIn(FORMAT_COLUMNAR, compressed_text)
            decoded_text = decode_text(compressed_text)
            decoded_obj = json.loads(decoded_text)
            self.assertEqual(len(decoded_obj["orders"]), 12)
            self.assertIn("[REDACTED:GITHUB_TOKEN:", decoded_obj["orders"][0]["token"])
            # structuredContent stays an ordinary dict (not columnar-encoded) and is redacted in place
            self.assertEqual(res["structuredContent"]["count"], 12)
            self.assertIn("[REDACTED:GITHUB_TOKEN:", res["structuredContent"]["leaked"])

            w_summary = wrap_proxy.audit.summary()
            self.assertTrue(w_summary["compression"]["applied"])
            self.assertGreater(w_summary["compression"]["saved_bytes"], 0)

            # 2. inspect: zero byte mutation while still reporting simulated savings
            i_out = io.BytesIO()
            i_err = io.StringIO()
            inspect_proxy = McpGateProxy(
                mode="inspect",
                command=[sys.executable, "-u", "-c", server_code],
                workspace_root=tmp,
                client_in=io.BytesIO(raw_req_bytes),
                client_out=i_out,
                diag_err=i_err,
            )
            inspect_proxy.run()

            i_msgs = [json.loads(line) for line in i_out.getvalue().decode("utf-8").splitlines() if line.strip()]
            i_call = next(m for m in i_msgs if m["id"] == 3)
            self.assertNotIn(FORMAT_COLUMNAR, i_call["result"]["content"][0]["text"])
            self.assertIn(fake_gh, i_call["result"]["content"][0]["text"])
            i_summary = inspect_proxy.audit.summary()
            self.assertFalse(i_summary["compression"]["applied"])
            self.assertGreater(i_summary["compression"]["saved_bytes"], 0)

    def test_cli_decode_file_roundtrips_compressed_payload(self) -> None:
        from mcp_gate.cli import main as cli_main

        orig = json.dumps(
            [{"id": i, "status": "ok", "note": f"row {i} | ok"} for i in range(12)],
            ensure_ascii=False,
            indent=2,
        ) + "\n"
        compressed, changed = encode_text(orig)
        self.assertTrue(changed)
        with tempfile.TemporaryDirectory() as tmp:
            in_path = Path(tmp) / "compressed.txt"
            out_path = Path(tmp) / "restored.txt"
            in_path.write_text(compressed, encoding="utf-8")
            self.assertEqual(cli_main(["decode", "--file", str(in_path), "--out", str(out_path)]), 0)
            self.assertEqual(out_path.read_text(encoding="utf-8"), orig)


if __name__ == "__main__":
    unittest.main()
