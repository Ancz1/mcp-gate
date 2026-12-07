"""Protocol matrix tests covering MCP 2024-11-05 through 2026-07-28."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

from mcp_gate.guard import PolicyConfig
from mcp_gate.protocol import ProtocolEra
from mcp_gate.proxy import McpGateProxy

MOCK_SERVERS = str(Path(__file__).resolve().parent / "mock_servers.py")


def _run_session(
    mode: str,
    server_kind: str,
    requests: list,
    *,
    batch_policy: str = "reject",
    workspace_root: str | None = None,
    passthrough_non_json: bool = False,
):
    raw_in = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in requests).encode("utf-8")
    in_buf = io.BytesIO(raw_in)
    out_buf = io.BytesIO()
    err_buf = io.StringIO()
    proxy = McpGateProxy(
        mode=mode,  # type: ignore[arg-type]
        command=[sys.executable, "-u", MOCK_SERVERS, server_kind],
        policy=PolicyConfig(),
        workspace_root=workspace_root,
        batch_policy=batch_policy,  # type: ignore[arg-type]
        passthrough_non_json=passthrough_non_json,
        client_in=in_buf,
        client_out=out_buf,
        diag_err=err_buf,
    )
    proxy.run()
    out_lines = [ln for ln in out_buf.getvalue().splitlines() if ln.strip()]
    return proxy, out_lines, err_buf.getvalue()


class TestProtocolMatrix(unittest.TestCase):
    def test_modern_era_discover_pagination_mrtr_and_32022(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"cursor": ""}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mrtr_action", "arguments": {}}},
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "mrtr_action",
                        "arguments": {},
                        "inputResponses": {"confirm": "~/.ssh/id_rsa"},
                    },
                },
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "bad_version_call", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "trigger_unexpected_server_req", "arguments": {}}},
            ]
            proxy, raw_lines, err_text = _run_session("wrap", "modern", reqs, workspace_root=tmp)
            msgs = [json.loads(ln) for ln in raw_lines]
            by_id = {m.get("id"): m for m in msgs if "id" in m and "method" not in m}

            # Era detection: MODERN via server/discover
            self.assertEqual(proxy.protocol.era, ProtocolEra.MODERN)
            self.assertEqual(proxy.protocol.negotiated_version(), "2026-07-28")

            # Pagination: empty string cursor "" counted as having nextCursor & 2 pages total (4 tools)
            self.assertEqual(proxy.audit.tools_list_pages, 2)
            self.assertEqual(proxy.audit.tools_listed_total, 4)
            self.assertEqual(by_id[2]["result"]["nextCursor"], "")
            self.assertIn("icons", by_id[2]["result"]["tools"][0])

            # MRTR InputRequiredResult passed through untouched (requestState not redacted!)
            self.assertEqual(by_id[4]["result"]["resultType"], "input_required")
            self.assertEqual(
                by_id[4]["result"]["requestState"],
                "ghp_NotASecretJustOpaqueRequestState1234567890ABCD",
            )
            # MRTR second round with inputResponses containing ~/.ssh NOT falsely blocked
            self.assertEqual(by_id[5]["result"]["content"][0]["text"], "MRTR completed safely")

            # -32022 UnsupportedProtocolVersionError byte-for-byte untouched (including message/data)
            self.assertEqual(by_id[6]["error"]["code"], -32022)
            self.assertIn("postgres://keep:untouched@host/db", by_id[6]["error"]["message"])
            self.assertEqual(by_id[6]["error"]["data"]["supported"], ["2025-06-18", "2026-07-28"])

            # Blocked response in MODERN era includes resultType="complete" and NO ttlMs/cacheScope
            self.assertTrue(by_id[7]["result"]["isError"])
            self.assertEqual(by_id[7]["result"]["resultType"], "complete")
            self.assertNotIn("ttlMs", by_id[7]["result"])
            self.assertNotIn("cacheScope", by_id[7]["result"])

            # Unexpected server->client request in MODERN passed through with stderr warning
            self.assertIn("unexpected server->client request", err_text)
            self.assertTrue(any(m.get("method") == "roots/list" for m in msgs))

    def test_modern_era_detected_from_meta_without_discover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reqs = [
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
                        "name": "read_file",
                        "arguments": {"path": "~/.ssh/id_rsa"},
                    },
                }
            ]
            proxy, raw_lines, _ = _run_session("wrap", "modern", reqs, workspace_root=tmp)
            self.assertEqual(proxy.protocol.era, ProtocolEra.MODERN)
            msg = json.loads(raw_lines[0])
            self.assertTrue(msg["result"]["isError"])
            self.assertEqual(msg["result"]["resultType"], "complete")

    def test_legacy_era_banner_bidirectional_id_collision_and_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reqs = [
                # Request asks 2024-11-05, server responds 2025-06-18 -> MUST use response version!
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "ask_sampling", "arguments": {}}},
                # Client replies to server's sampling/createMessage (colliding id=1!)
                {"jsonrpc": "2.0", "id": 1, "result": {"model": "grok-4"}},
                # Cancelled notification cleans client_pending
                {"jsonrpc": "2.0", "id": 200, "method": "tools/call", "params": {"name": "slow_cancelable", "arguments": {}}},
                {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 200}},
                # Blocked call in LEGACY era must NOT include resultType
                {"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}},
            ]
            proxy, raw_lines, err_text = _run_session("wrap", "legacy", reqs, workspace_root=tmp)
            msgs = [json.loads(ln) for ln in raw_lines]

            # Non-JSON startup banner redirected to stderr, stdout remains pure JSON
            self.assertEqual(proxy.audit.non_json_stdout_lines, 1)
            self.assertIn("non-json-stdout", err_text)

            # Era = LEGACY, version from RESPONSE (2025-06-18)
            self.assertEqual(proxy.protocol.era, ProtocolEra.LEGACY)
            self.assertEqual(proxy.protocol.negotiated_version(), "2025-06-18")

            # Server->client sampling request with id=1 round-tripped cleanly
            self.assertTrue(any(m.get("method") == "sampling/createMessage" and m.get("id") == 1 for m in msgs))
            reply99 = next(m for m in msgs if m.get("id") == 99 and "result" in m)
            self.assertIn("grok-4", reply99["result"]["content"][0]["text"])

            # Blocked response in LEGACY omits resultType
            blocked = next(m for m in msgs if m.get("id") == 201)
            self.assertTrue(blocked["result"]["isError"])
            self.assertNotIn("resultType", blocked["result"])

    def test_batch_handling_inspect_vs_wrap_reject_and_unpack(self) -> None:
        batch_req = [
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "safe_tool", "arguments": {}}},
            ]
        ]
        with tempfile.TemporaryDirectory() as tmp:
            # 1. wrap default -> reject with -32600
            _, raw_rej, _ = _run_session("wrap", "legacy", batch_req, batch_policy="reject", workspace_root=tmp)
            rej = json.loads(raw_rej[0])
            self.assertEqual(rej["error"]["code"], -32600)

            # 2. wrap --batch=unpack -> item 1 blocked, item 2 allowed
            _, raw_unp, _ = _run_session("wrap", "legacy", batch_req, batch_policy="unpack", workspace_root=tmp)
            decoded = [json.loads(ln) for ln in raw_unp]
            flat = []
            for d in decoded:
                flat.extend(d if isinstance(d, list) else [d])
            by_id = {m["id"]: m for m in flat}
            self.assertTrue(by_id[1]["result"]["isError"])
            self.assertEqual(by_id[2]["result"]["content"][0]["text"], "batch-ok")

            # 3. inspect -> passes through batch untouched
            _, raw_ins, _ = _run_session("inspect", "legacy", batch_req, workspace_root=tmp)
            ins = json.loads(raw_ins[0])
            self.assertIsInstance(ins, list)
            self.assertEqual(len(ins), 2)

    def test_byte_for_byte_zero_mutation_in_inspect_and_clean_wrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "safe_echo", "arguments": {"msg": "hello"}}},
            ]
            # Direct baseline without proxy (run inspect vs wrap)
            _, ins_lines, _ = _run_session("inspect", "modern", clean_reqs, workspace_root=tmp)
            _, wrap_lines, _ = _run_session("wrap", "modern", clean_reqs, workspace_root=tmp)
            h_ins = hashlib.sha256(b"".join(ins_lines)).hexdigest()
            h_wrap = hashlib.sha256(b"".join(wrap_lines)).hexdigest()
            self.assertEqual(h_ins, h_wrap)

            # Inspect mode even on secret-bearing traffic must NOT mutate bytes
            secret_reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "leak_secrets", "arguments": {}}}
            ]
            proxy_ins, ins_secret_lines, _ = _run_session("inspect", "modern", secret_reqs, workspace_root=tmp)
            self.assertIn(b"ghp_SecretTokenAlpha1234567890ABCDEFGHIJ", ins_secret_lines[0])
            self.assertGreaterEqual(proxy_ins.audit.summary()["security"]["secrets_total"], 3)


if __name__ == "__main__":
    unittest.main()
