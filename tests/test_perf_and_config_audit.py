"""Performance budget tests (1KB/5MB) and static audit-config / CLI tests."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from mcp_gate.cli import main as cli_main
from mcp_gate.config_audit import audit_config_files
from mcp_gate.protocol import looks_like_json_bytes
from mcp_gate.redact import SecretRedactor


class TestPerformanceAndConfigAudit(unittest.TestCase):
    def test_performance_budgets_1kb_5mb_and_non_json(self) -> None:
        redactor = SecretRedactor()

        # 1. 1KB message <= 1ms average (allow generous CI headroom, assert strictly < 1ms avg)
        sample_1kb = ("normal json log output key=value " * 30) + "ghp_PerfToken1234567890ABCDEFGHIJKLMNOPQ"
        t0 = time.perf_counter()
        iters = 200
        for _ in range(iters):
            redactor.redact_text(sample_1kb)
        avg_1kb_ms = ((time.perf_counter() - t0) / iters) * 1000.0
        self.assertLess(avg_1kb_ms, 1.0, f"1KB avg redaction took {avg_1kb_ms:.3f}ms (>1ms budget)")

        # 2. 5MB tools/call text with redaction enabled <= 50ms (test budget 150ms on slow CI, log real ms)
        chunk = "INFO worker=batch-04 status=200 duration_ms=12 path=/api/v1/items\n"
        repeats = (5 * 1024 * 1024) // len(chunk)
        payload_5mb = (chunk * repeats) + "leaked=ghp_FiveMegabyteTestSecret1234567890ABCDEF\n"
        t1 = time.perf_counter()
        out_5mb, findings = redactor.redact_text(payload_5mb)
        elapsed_5mb_ms = (time.perf_counter() - t1) * 1000.0
        self.assertEqual(len(findings), 1)
        self.assertNotIn("ghp_FiveMegabyteTestSecret", out_5mb)
        budget_5mb = 120.0 if __import__("os").environ.get("CI") else 50.0
        self.assertLess(elapsed_5mb_ms, budget_5mb, f"5MB redaction took {elapsed_5mb_ms:.1f}ms (>{budget_5mb:.0f}ms budget)")

        # 3. 5MB non-JSON fast prefix reject <= 10ms
        non_json_5mb = b"WARNING startup banner " + (b"x" * (5 * 1024 * 1024))
        t2 = time.perf_counter()
        is_json = looks_like_json_bytes(non_json_5mb)
        elapsed_non_json_ms = (time.perf_counter() - t2) * 1000.0
        self.assertFalse(is_json)
        self.assertLess(elapsed_non_json_ms, 10.0, f"5MB non-JSON check took {elapsed_non_json_ms:.2f}ms")

    def test_audit_config_static_scan_and_zero_plaintext_echo(self) -> None:
        sample_cfg = Path(__file__).resolve().parent.parent / "examples" / "sample_mcp_config.json"
        report = audit_config_files([sample_cfg])
        s = report["summary"]
        self.assertEqual(s["server_count"], 6)
        self.assertGreaterEqual(s["plaintext_secrets_found"], 2)
        self.assertEqual(s["unauthenticated_remote_servers"], 1)

        serialized = json.dumps(report)
        # Raw secrets MUST NEVER be echoed in the config audit report!
        self.assertNotIn("ghp_ExampleHardcodedToken", serialized)
        self.assertNotIn("ExamplePass2026", serialized)

        by_name = {srv["name"]: srv for srv in report["servers"]}
        self.assertEqual(by_name["filesystem"]["inferred_capabilities"], ["filesystem"])
        self.assertEqual(by_name["custom-ops-helper"]["inferred_capabilities"], ["unknown"])
        self.assertEqual(by_name["custom-ops-helper"]["capability_confidence"], "unknown")
        self.assertEqual(by_name["internal-crm-remote"]["risk_level"], "HIGH")

    def test_cli_check_policy_and_demo_report(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        pol_path = repo_root / "config" / "policy.example.json"
        self.assertEqual(cli_main(["check-policy", str(pol_path)]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "demo.html"
            rc = cli_main(["demo-report", "--html-out", str(html_out)])
            self.assertEqual(rc, 0)
            html_doc = html_out.read_text(encoding="utf-8")
            self.assertIn("mcp-gate", html_doc)
            self.assertIn("Static Config Audit", html_doc)
            self.assertIn("简体中文", html_doc)
            self.assertNotIn("ghp_DemoSecretToken", html_doc)
            self.assertNotIn("SuperSecret99", html_doc)


if __name__ == "__main__":
    unittest.main()
