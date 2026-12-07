"""Security tests for call-time firewall, dual-channel redaction, HMAC stability, and zero-leak audit."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

from mcp_gate.audit import AuditRecorder
from mcp_gate.guard import CallTimeGuard, PolicyConfig
from mcp_gate.proxy import McpGateProxy
from mcp_gate.redact import SecretRedactor

MOCK_SERVERS = str(Path(__file__).resolve().parent / "mock_servers.py")


class TestGuardAndRedaction(unittest.TestCase):
    def test_all_builtin_secret_patterns_recall(self) -> None:
        redactor = SecretRedactor()
        # Construct synthetic test fixtures via concatenation so static secret scanners
        # (e.g. GitHub Push Protection) do not flag fake unit-test tokens as live credentials.
        samples = {
            "XAI_KEY": "xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "OPENAI_KEY": "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "ANTHROPIC_KEY": "sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "GITHUB_TOKEN": "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD",
            "GITHUB_PAT_FINE": "github_" + "pat_11AAAAAA0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd",
            "AWS_ACCESS_KEY": "AKIA" + "IOSFODNN7EXAMPLE",
            "SLACK_TOKEN": "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx",
            "STRIPE_KEY": "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "JWT": "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "PEM_PRIVATE_KEY": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END OPENSSH PRIVATE KEY-----",
            "DB_URI_SECRET": "postgres://" + "app_user:VerySecretPass99@db.internal:5432/prod_db",
            "GOOGLE_API_KEY": "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
        }
        for expected_kind, secret in samples.items():
            redacted, findings = redactor.redact_text(f"val={secret}")
            self.assertNotIn(secret, redacted, f"Secret {expected_kind} was not redacted")
            self.assertEqual(len(findings), 1, f"Expected 1 hit for {expected_kind}")
            self.assertEqual(findings[0].kind, expected_kind)
            self.assertIn(f"[REDACTED:{expected_kind}:{findings[0].hmac_id}]", redacted)

    def test_zero_false_positives_on_benign_identifiers(self) -> None:
        redactor = SecretRedactor()
        benign_samples = [
            "uuid=550e8400-e29b-41d4-a716-446655440000",
            "git_sha1=a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
            "git_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "short_b64=SGVsbG8gd29ybGQhIFRoaXMgaXMgYSB0ZXN0Lg==",
            "url=https://github.com/Ancz1/mcp-gate/releases/tag/v0.1.0",
            "url2=https://api.example.com/v1/items?cursor=abc123&limit=50",
            "code=def solve(x): return x * 42 # normal comment about .env files",
        ]
        for text in benign_samples:
            out, findings = redactor.redact_text(text)
            self.assertEqual(findings, [], f"False positive on benign text: {text}")
            self.assertEqual(out, text)

    def test_hmac_placeholder_stable_within_session_and_unlinkable_across_sessions(self) -> None:
        secret = "ghp_SameSecretToken1234567890ABCDEFGHIJK"
        r1 = SecretRedactor()
        r2 = SecretRedactor()

        out1, f1 = r1.redact_text(f"a={secret} b={secret}")
        out2, f2 = r2.redact_text(f"a={secret}")

        self.assertEqual(len(f1), 2)
        self.assertEqual(f1[0].hmac_id, f1[1].hmac_id)
        self.assertNotEqual(f1[0].hmac_id, f2[0].hmac_id)
        self.assertNotIn(secret, out1)
        self.assertNotIn(secret, out2)

    def test_dual_channel_redaction_preserves_types_and_excludes_protocol_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report_file = Path(tmp) / "audit.jsonl"
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "leak_secrets", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "db_error", "arguments": {}}},
            ]
            in_buf = io.BytesIO("".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8"))
            out_buf = io.BytesIO()
            err_buf = io.StringIO()
            proxy = McpGateProxy(
                mode="wrap",
                command=[sys.executable, "-u", MOCK_SERVERS, "modern"],
                workspace_root=tmp,
                report_path=report_file,
                client_in=in_buf,
                client_out=out_buf,
                diag_err=err_buf,
            )
            proxy.run()

            msgs = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            by_id = {m["id"]: m for m in msgs}

            # 1. Both content[].text and structuredContent redacted with SAME HMAC tag!
            res2 = by_id[2]["result"]
            self.assertEqual(res2["ttlMs"], 5000)
            self.assertEqual(res2["cacheScope"], "private")
            self.assertEqual(res2["structuredContent"]["count"], 2)
            self.assertIs(res2["structuredContent"]["ok"], True)
            self.assertEqual(res2["structuredContent"]["uuid"], "550e8400-e29b-41d4-a716-446655440000")

            content_text = res2["content"][0]["text"]
            sc_token = res2["structuredContent"]["api_key"]
            self.assertNotIn("ghp_SecretTokenAlpha", content_text)
            self.assertNotIn("ghp_SecretTokenAlpha", sc_token)
            self.assertIn(sc_token, content_text)  # Same HMAC tag across channels!
            self.assertNotIn("SecretPass99", res2["structuredContent"]["nested"][0]["db"])

            # _meta excluded key untouched!
            self.assertEqual(
                res2["_meta"]["requestState"],
                "xai-MetaExcludedShouldNotBeTouched1234567890",
            )

            # 2. error.message redacted
            err3 = by_id[3]["error"]
            self.assertEqual(err3["code"], -32000)
            self.assertNotIn("TopSecretPw123", err3["message"])
            self.assertIn("[REDACTED:DB_URI_SECRET:", err3["message"])

            # 3. upstream stderr secret redacted
            self.assertNotIn("xai-StderrLeakedSecretKey", err_buf.getvalue())
            self.assertIn("[REDACTED:XAI_KEY:", err_buf.getvalue())

            # 4. Audit JSONL contains ZERO raw secrets or snippets; POSIX 0600 enforced
            raw_audit = report_file.read_text(encoding="utf-8")
            self.assertNotIn("ghp_SecretTokenAlpha", raw_audit)
            self.assertNotIn("TopSecretPw123", raw_audit)
            self.assertNotIn("xai-StderrLeakedSecretKey", raw_audit)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(report_file).st_mode), 0o600)

    def test_path_and_shell_guard_scoping_and_expanduser_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guard = CallTimeGuard(PolicyConfig(), workspace_root=tmp)

            # 1. ~/.ssh/id_rsa MUST expand ~ BEFORE relative workspace join and be blocked!
            d_ssh = guard.evaluate_tool_call({"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}})
            self.assertFalse(d_ssh.allowed)
            self.assertIn("ssh", d_ssh.policy_code)

            # 2. Relative ../.env escape resolved against --root (not process CWD)
            d_env = guard.evaluate_tool_call({"name": "read_file", "arguments": {"path": "../.env"}})
            self.assertFalse(d_env.allowed)

            # 3. Normal file inside workspace allowed
            d_ok = guard.evaluate_tool_call({"name": "read_file", "arguments": {"path": "src/app.py"}})
            self.assertTrue(d_ok.allowed)

            # 4. Non-path text parameter mentioning .env or rm -rf is NOT falsely blocked!
            d_issue = guard.evaluate_tool_call(
                {"name": "create_issue", "arguments": {"body": "Never commit .env or run rm -rf / in CI"}}
            )
            self.assertTrue(d_issue.allowed)

            # 5. Shell tool with destructive command IS blocked
            d_rm = guard.evaluate_tool_call({"name": "run_shell", "arguments": {"command": "rm -rf /tmp/foo"}})
            self.assertFalse(d_rm.allowed)
            self.assertEqual(d_rm.policy_code, "shell.dangerous_pattern")

            # 6. Windows cross-drive path treated as outside workspace (never crashes with ValueError)
            if sys.platform == "win32":
                other_drive = "Z:\\outside\\secret.txt" if not tmp.upper().startswith("Z:") else "C:\\outside\\secret.txt"
                d_drive = guard.evaluate_tool_call({"name": "read_file", "arguments": {"path": other_drive}})
                self.assertFalse(d_drive.allowed)
                self.assertEqual(d_drive.policy_code, "path.workspace")

    def test_audit_recorder_field_allowlist_strips_arbitrary_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "events.jsonl"
            rec = AuditRecorder(mode="wrap", report_path=p)
            ev = rec.record_event(
                "secret_redacted",
                kind="GITHUB_TOKEN",
                hmac_id="abc123",
                raw_snippet="SHOULD_NEVER_APPEAR",
                secret="ghp_SHOULD_NEVER_APPEAR",
            )
            rec.close()
            self.assertNotIn("raw_snippet", ev)
            self.assertNotIn("secret", ev)
            content = p.read_text(encoding="utf-8")
            self.assertNotIn("SHOULD_NEVER_APPEAR", content)


if __name__ == "__main__":
    unittest.main()
