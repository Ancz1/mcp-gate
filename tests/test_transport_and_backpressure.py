"""Transport, Windows .cmd round-trip, 5MB line, stderr drain, and backpressure tests."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from mcp_gate.proxy import McpGateProxy
from mcp_gate.transport import (
    BoundedLineReader,
    BoundedMessageQueue,
    CommandResolutionError,
    resolve_upstream_command,
)

MOCK_SERVERS = str(Path(__file__).resolve().parent / "mock_servers.py")


class TestTransportAndBackpressure(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows .cmd wrapper test only runs on win32")
    def test_windows_cmd_roundtrip_and_safety_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_echo = Path(tmp) / "echo_argv.py"
            py_echo.write_text(
                "import json, sys; print(json.dumps(sys.argv[1:], ensure_ascii=False))\n",
                encoding="utf-8",
            )
            cmd_shim = Path(tmp) / "echo_shim.cmd"
            cmd_shim.write_text(
                f'@echo off\r\n"{sys.executable}" -X utf8 "{py_echo}" %*\r\n',
                encoding="utf-8",
            )

            # 1. Default without --allow-cmd-wrapper MUST reject .cmd
            with self.assertRaises(CommandResolutionError):
                resolve_upstream_command([str(cmd_shim), "hello"], allow_cmd_wrapper=False)

            # 2. '%' parameter MUST be explicitly rejected even with --allow-cmd-wrapper
            with self.assertRaises(CommandResolutionError):
                resolve_upstream_command([str(cmd_shim), "%PATH%"], allow_cmd_wrapper=True)

            # 3. Round-trip fidelity on tricky args: &, |, ^, space, ", ', Chinese
            tricky_args = [
                "a&b",
                "x|y",
                "caret^val",
                "hello world",
                'quote"inside',
                "single'quote",
                "中文参数测试",
            ]
            resolved = resolve_upstream_command([str(cmd_shim), *tricky_args], allow_cmd_wrapper=True)
            self.assertTrue(resolved.used_cmd_wrapper)
            proc = subprocess.run(
                resolved.popen_args,
                shell=False,
                capture_output=True,
                check=True,
            )
            received = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(received, tricky_args)

    def test_bounded_line_reader_handles_5mb_and_discards_oversized(self) -> None:
        # 5MB line within 8MB limit passes intact
        big = (b'{"data":"' + (b"x" * (5 * 1024 * 1024)) + b'"}\n')
        reader = BoundedLineReader(io.BytesIO(big), max_bytes=8 * 1024 * 1024)
        line, discarded = reader.readline()
        self.assertEqual(discarded, 0)
        self.assertEqual(line, big)

        # Oversized line > 100KB discarded cleanly, following small line still intact!
        oversized = (b"Z" * 150_000) + b"\n"
        small = b'{"ok":true}\n'
        reader2 = BoundedLineReader(io.BytesIO(oversized + small), max_bytes=100_000)
        l1, d1 = reader2.readline()
        self.assertEqual(l1, b"")
        self.assertEqual(d1, len(oversized))
        l2, d2 = reader2.readline()
        self.assertEqual(d2, 0)
        self.assertEqual(l2, small)

    def test_5mb_line_oversized_and_heavy_stderr_flood_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "big_5mb", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "flood_stderr", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}},
            ]
            in_buf = io.BytesIO("".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8"))
            out_buf = io.BytesIO()
            err_buf = io.StringIO()
            proxy = McpGateProxy(
                mode="wrap",
                command=[sys.executable, "-u", MOCK_SERVERS, "stress"],
                workspace_root=tmp,
                max_line_bytes=8 * 1024 * 1024,
                client_in=in_buf,
                client_out=out_buf,
                diag_err=err_buf,
            )
            proxy.run()

            lines = [ln for ln in out_buf.getvalue().splitlines() if ln.strip()]
            by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in lines}

            # 5MB line delivered intact
            self.assertEqual(len(by_id[1]["result"]["content"][0]["text"]), 5 * 1024 * 1024)
            # Heavy stderr flood drained without deadlock and redacted
            self.assertEqual(by_id[2]["result"]["content"][0]["text"], "flooded")
            self.assertNotIn("ghp_StderrFloodSecret", err_buf.getvalue())
            self.assertIn("[REDACTED:GITHUB_TOKEN:", err_buf.getvalue())
            # Final blocked response right before EOF was NOT dropped during shutdown!
            self.assertTrue(by_id[3]["result"]["isError"])

    def test_oversized_response_discarded_and_audited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "oversized", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "slow_echo", "arguments": {}}},
            ]
            in_buf = io.BytesIO("".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8"))
            out_buf = io.BytesIO()
            err_buf = io.StringIO()
            proxy = McpGateProxy(
                mode="wrap",
                command=[sys.executable, "-u", MOCK_SERVERS, "stress"],
                workspace_root=tmp,
                max_line_bytes=1 * 1024 * 1024,  # 1MB cap vs 3MB response
                client_in=in_buf,
                client_out=out_buf,
                diag_err=err_buf,
            )
            proxy.run()
            lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["id"], 2)
            self.assertEqual(proxy.audit.oversized_lines_discarded, 1)
            self.assertIn("line-too-large", err_buf.getvalue())

    def test_backpressure_queue_blocks_warns_and_never_deadlocks(self) -> None:
        warnings: list[float] = []
        q = BoundedMessageQueue(
            max_items=2,
            max_bytes=1024,
            slow_warn_s=0.05,
            on_slow=lambda dt: warnings.append(dt),
        )
        received: list[bytes] = []

        def slow_consumer() -> None:
            time.sleep(0.12)
            while True:
                got, item = q.get(timeout=1.0)
                if not got or item is None:
                    break
                received.append(item)
                time.sleep(0.02)

        t = threading.Thread(target=slow_consumer)
        t.start()
        for i in range(5):
            q.put(f"msg-{i}".encode("utf-8"))
        q.put(None)
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(received), 5)
        self.assertGreaterEqual(len(warnings), 1)

    def test_inherit_stderr_without_fileno_falls_back_safely(self) -> None:
        # Simulate pytest/GUI environment where sys.stderr has no fileno()
        old_stderr = sys.stderr
        sys.stderr = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                reqs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow_echo", "arguments": {}}}]
                in_buf = io.BytesIO((json.dumps(reqs[0]) + "\n").encode("utf-8"))
                out_buf = io.BytesIO()
                err_buf = io.StringIO()
                proxy = McpGateProxy(
                    mode="inspect",
                    command=[sys.executable, "-u", MOCK_SERVERS, "stress"],
                    workspace_root=tmp,
                    inherit_stderr=True,
                    client_in=in_buf,
                    client_out=out_buf,
                    diag_err=err_buf,
                )
                proxy.run()
                resp = json.loads(out_buf.getvalue().decode("utf-8").strip())
                self.assertEqual(resp["result"]["content"][0]["text"], "slow_ok")
        finally:
            sys.stderr = old_stderr


if __name__ == "__main__":
    unittest.main()
