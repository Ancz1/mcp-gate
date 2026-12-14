"""Command-line interface for mcp-gate."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import sys
import tempfile
from typing import Sequence

from .audit import open_secure_file, render_audit_html
from .compress import decode_text
from .config_audit import (
    audit_config_files,
    discover_default_config_paths,
    format_config_audit_text,
)
from .guard import PolicyConfig
from .proxy import McpGateProxy
from .transport import CommandResolutionError, DEFAULT_MAX_LINE_BYTES


def _split_upstream_command(raw_cmd: list[str]) -> list[str]:
    if raw_cmd and raw_cmd[0] == "--":
        return raw_cmd[1:]
    return raw_cmd


def cmd_audit_config(args: argparse.Namespace) -> int:
    paths: list[Path] = []
    for opt in (args.claude, args.cursor, args.grok):
        if opt:
            paths.append(Path(opt))
    for fp in args.file or []:
        paths.append(Path(fp))
    if not paths:
        paths = discover_default_config_paths()

    existing = [p for p in paths if p.is_file()]
    if not existing:
        print(
            "No MCP configuration files found. Pass `--file <path>` (e.g. examples/sample_mcp_config.json).",
            file=sys.stderr,
        )
        return 1

    report = audit_config_files(existing)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_config_audit_text(report))

    if args.html_out:
        empty_session = {
            "mode": "audit-config",
            "era": "STATIC",
            "protocol_version": None,
            "messages": {"client_to_server": 0, "server_to_client": 0},
            "bytes": {"client_to_server": 0, "server_to_client": 0, "tools_list_bytes": 0, "max_tool_response_bytes": 0},
            "estimated_tokens": {"tools_list": 0, "server_to_client_total": 0},
            "security": {"blocked_total": 0, "blocked_by_policy": {}, "secrets_total": 0, "secrets_by_kind": {}, "secrets_by_channel": {}},
            "transport_health": {"non_json_stdout_lines": 0, "oversized_lines_discarded": 0, "batch_events": 0, "slow_consumer_warnings": 0},
        }
        html_doc = render_audit_html(session_summary=empty_session, events=[], config_audit=report)
        with open_secure_file(args.html_out) as fh:
            fh.write(html_doc)
        print(f"Wrote static HTML report to {args.html_out}", file=sys.stderr)

    return 0


def cmd_check_policy(args: argparse.Namespace) -> int:
    try:
        cfg = PolicyConfig.from_file(args.policy)
    except Exception as exc:  # noqa: BLE001
        print(f"Policy validation failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Policy OK: allow_tools={len(cfg.allow_tools)} deny_tools={len(cfg.deny_tools)} "
        f"enforce_workspace_root={cfg.enforce_workspace_root} "
        f"sensitive_paths={len(cfg.sensitive_paths)} shell_patterns={len(cfg.blocked_shell_patterns)}"
    )
    return 0


def _run_proxy_mode(mode: str, args: argparse.Namespace) -> int:
    upstream = _split_upstream_command(args.upstream)
    if not upstream:
        print("Error: missing upstream command after `--`.", file=sys.stderr)
        return 2
    policy = PolicyConfig.from_file(args.policy) if args.policy else PolicyConfig()
    proxy = McpGateProxy(
        mode=mode,  # type: ignore[arg-type]
        command=upstream,
        policy=policy,
        workspace_root=args.root,
        batch_policy=getattr(args, "batch", "reject"),
        compress=getattr(args, "compress", False),
        allow_cmd_wrapper=args.allow_cmd_wrapper,
        passthrough_non_json=args.passthrough_non_json,
        inherit_stderr=args.inherit_stderr,
        max_line_bytes=args.max_line_mb * 1024 * 1024,
        report_path=args.report,
    )
    try:
        rc = proxy.run(install_signal_handlers=True)
    except CommandResolutionError as exc:
        print(f"[mcp-gate:error] {exc}", file=sys.stderr)
        return 2

    print(proxy.audit.format_terminal_summary(), file=sys.stderr)
    if args.summary:
        proxy.audit.write_summary_json(args.summary)
    if args.html_out:
        html_doc = render_audit_html(session_summary=proxy.audit.summary(), events=proxy.audit.events)
        with open_secure_file(args.html_out) as fh:
            fh.write(html_doc)
    return rc


def cmd_decode(args: argparse.Namespace) -> int:
    """Losslessly decode a payload produced by `mcp-gate wrap --compress`."""
    if args.file:
        raw_text = Path(args.file).read_text(encoding="utf-8")
    else:
        raw_text = sys.stdin.read()
    restored = decode_text(raw_text)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(restored, encoding="utf-8")
    else:
        sys.stdout.write(restored)
        sys.stdout.flush()
    return 0


def cmd_demo_report(args: argparse.Namespace) -> int:
    """Run real mcp-gate engine over realistic fixtures to generate a static HTML showcase."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    sample_cfg_path = Path(args.config) if args.config else repo_root / "examples" / "sample_mcp_config.json"
    config_report = audit_config_files([sample_cfg_path]) if sample_cfg_path.is_file() else None

    # Execute a real subprocess wrap session against an inline local demo MCP server (zero fake numbers!)
    demo_server_code = r"""
import json, sys
print("Demo MCP server booted (non-JSON startup banner on stdout)", flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "server/discover":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"supportedVersions":["2026-07-28"],"ttlMs":60000,"cacheScope":"public"}}
    elif method == "tools/list":
        cur = (msg.get("params") or {}).get("cursor")
        if cur is None:
            resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"read_file"},{"name":"run_shell"},{"name":"query_db"}],"nextCursor":"","ttlMs":30000,"cacheScope":"public"}}
        else:
            resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"list_issues"},{"name":"list_orders"}],"ttlMs":30000,"cacheScope":"public"}}
    elif method == "tools/call":
        name = msg["params"]["name"]
        if name == "query_db":
            sys.stderr.write("WARN upstream stderr leaked postgres://svc_admin:SuperSecret99@db.internal:5432/prod\n")
            sys.stderr.flush()
            resp = {
                "jsonrpc":"2.0","id":mid,
                "result":{
                    "resultType":"complete","ttlMs":5000,"cacheScope":"private","isError":False,
                    "content":[{"type":"text","text":"Connected with token ghp_DemoSecretToken1234567890ABCDEFGHIJK and xai-DemoKey1234567890abcdefghijklmnop"}],
                    "structuredContent":{"rows":3,"owner_token":"ghp_DemoSecretToken1234567890ABCDEFGHIJK","request_uuid":"550e8400-e29b-41d4-a716-446655440000"}
                }
            }
        elif name == "list_orders":
            rows = [{"order_id": 1000 + i, "status": "shipped" if i % 2 == 0 else "pending", "region": "us-west-2", "amount_cents": 1900 + i * 25} for i in range(18)]
            resp = {
                "jsonrpc":"2.0","id":mid,
                "result":{
                    "resultType":"complete","ttlMs":5000,"cacheScope":"private","isError":False,
                    "content":[{"type":"text","text":json.dumps({"orders": rows}, separators=(",", ":"))}]
                }
            }
        elif name == "list_issues":
            resp = {"jsonrpc":"2.0","id":mid,"error":{"code":-32000,"message":"OperationalError: postgres://app:TopSecretPass42@10.0.0.8/orders"}}
        else:
            resp = {"jsonrpc":"2.0","id":mid,"result":{"resultType":"complete","content":[{"type":"text","text":"ok"}],"isError":False}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""
    client_requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"cursor": "", "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "../.env"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "rm -rf /tmp/prod-data"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "query_db", "arguments": {"sql": "SELECT count(*) FROM orders"}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "list_issues", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "list_orders", "arguments": {}}},
        [{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "~/.ssh/id_rsa"}}}],
    ]
    in_buf = io.BytesIO(
        "".join(json.dumps(r) + "\n" for r in client_requests).encode("utf-8")
    )
    out_buf = io.BytesIO()
    err_buf = io.StringIO()

    with tempfile.TemporaryDirectory() as tmp:
        proxy = McpGateProxy(
            mode="wrap",
            compress=True,
            command=[sys.executable, "-u", "-c", demo_server_code],
            workspace_root=tmp,
            client_in=in_buf,
            client_out=out_buf,
            diag_err=err_buf,
        )
        proxy.run(install_signal_handlers=False)

    html_doc = render_audit_html(
        session_summary=proxy.audit.summary(),
        events=proxy.audit.events,
        config_audit=config_report,
    )
    out_path = Path(args.html_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    print(f"Generated real demo audit dashboard at {out_path} ({out_path.stat().st_size} bytes)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-gate",
        description="Zero-dependency call-time security gateway and read-only auditor for MCP stdio servers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cfg = sub.add_parser("audit-config", help="Statically scan MCP client config files without launching any server.")
    p_cfg.add_argument("--claude", help="Path to ~/.claude.json")
    p_cfg.add_argument("--cursor", help="Path to ~/.cursor/mcp.json")
    p_cfg.add_argument("--grok", help="Path to ~/.grok/mcp.json")
    p_cfg.add_argument("--file", action="append", help="Additional MCP config JSON file(s) to scan.")
    p_cfg.add_argument("--json", action="store_true", help="Print structured JSON output.")
    p_cfg.add_argument("--html-out", help="Write static HTML audit report.")
    p_cfg.set_defaults(func=cmd_audit_config)

    p_pol = sub.add_parser("check-policy", help="Validate a mcp-gate policy JSON file.")
    p_pol.add_argument("policy", help="Path to policy JSON.")
    p_pol.set_defaults(func=cmd_check_policy)

    for mode_name, help_text in (
        ("inspect", "Read-only observer proxy (zero message mutation; audits traffic and secret exposure)."),
        ("wrap", "Call-time security gateway (enforces firewall policy and outbound boundary redaction)."),
    ):
        p = sub.add_parser(mode_name, help=help_text)
        p.add_argument("--policy", help="Path to policy JSON (defaults to built-in safe defaults).")
        p.add_argument("--root", help="Workspace root directory for path boundary checks (default: CWD).")
        p.add_argument("--report", help="Write incremental JSONL audit events to path (POSIX 0600).")
        p.add_argument("--summary", help="Write final summary JSON to path (POSIX 0600).")
        p.add_argument("--html-out", help="Write final static HTML audit dashboard.")
        p.add_argument("--max-line-mb", type=int, default=DEFAULT_MAX_LINE_BYTES // (1024 * 1024))
        p.add_argument("--allow-cmd-wrapper", action="store_true", help="Opt in to Windows .cmd/.bat wrapper execution.")
        p.add_argument("--passthrough-non-json", action="store_true", help="Forward upstream non-JSON stdout lines instead of redirecting to stderr.")
        p.add_argument("--inherit-stderr", action="store_true", help="Inherit stderr directly instead of draining/redacting via T5.")
        if mode_name == "wrap":
            p.add_argument("--batch", choices=["reject", "unpack"], default="reject", help="How to handle JSON-RPC batch arrays in wrap mode.")
            p.add_argument("--compress", action="store_true", help="Reversibly compress tools/call text outputs after redaction (lossless JSON columnar + identical line folding).")
        p.add_argument("upstream", nargs=argparse.REMAINDER, help="Upstream MCP server command after `--`.")
        p.set_defaults(func=lambda a, m=mode_name: _run_proxy_mode(m, a))

    p_demo = sub.add_parser("demo-report", help="Run real local demo fixtures and export a static HTML showcase.")
    p_demo.add_argument("--config", help="Optional sample MCP config JSON path.")
    p_demo.add_argument("--html-out", default="docs/index.html", help="Output HTML path.")
    p_demo.set_defaults(func=cmd_demo_report)

    p_dec = sub.add_parser("decode", help="Losslessly decode text compressed by `mcp-gate wrap --compress`.")
    p_dec.add_argument("--file", help="Input file path (defaults to stdin if omitted).")
    p_dec.add_argument("--out", help="Output file path (defaults to stdout if omitted).")
    p_dec.set_defaults(func=cmd_decode)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
