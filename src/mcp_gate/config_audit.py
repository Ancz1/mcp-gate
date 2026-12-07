"""Zero-execution static MCP client configuration auditor (`mcp-gate audit-config`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .redact import SecretRedactor

# Heuristic capability mapping ONLY for well-known MCP server packages/identifiers.
# Unrecognized servers MUST be reported as `unknown` (static scan cannot enumerate runtime tools).
KNOWN_PACKAGE_CAPABILITIES: list[tuple[str, list[str], str]] = [
    ("server-filesystem", ["filesystem"], "MEDIUM"),
    ("filesystem", ["filesystem"], "MEDIUM"),
    ("server-postgres", ["database"], "HIGH"),
    ("postgres", ["database"], "HIGH"),
    ("sqlite", ["database", "filesystem"], "MEDIUM"),
    ("mysql", ["database"], "HIGH"),
    ("playwright", ["browser", "network", "exec"], "HIGH"),
    ("puppeteer", ["browser", "network", "exec"], "HIGH"),
    ("shell", ["shell-exec"], "HIGH"),
    ("terminal", ["shell-exec"], "HIGH"),
    ("bash", ["shell-exec"], "HIGH"),
    ("desktop-commander", ["shell-exec", "filesystem"], "HIGH"),
    ("server-github", ["vcs", "network"], "MEDIUM"),
    ("github-server", ["vcs", "network"], "MEDIUM"),
    ("github-mcp-server", ["vcs", "network"], "MEDIUM"),
    ("fetch", ["network"], "LOW"),
    ("memory", ["local-storage"], "LOW"),
    ("context7", ["network"], "LOW"),
]

SECRET_ENV_KEY_HINTS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASS", "AUTH", "CREDENTIAL", "PRIVATE")


def discover_default_config_paths() -> list[Path]:
    home = Path.home()
    candidates = [
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
        home / ".grok" / "mcp.json",
        Path.cwd() / ".mcp.json",
    ]
    return [p for p in candidates if p.is_file()]


def _infer_capabilities(name: str, command: str, args: list[str], url: str) -> tuple[list[str], str, bool]:
    haystack = " ".join([name, command, *args, url]).lower()
    caps: list[str] = []
    base_risk = "LOW"
    matched_known = False
    rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    for token, inferred, risk in KNOWN_PACKAGE_CAPABILITIES:
        if token in haystack:
            matched_known = True
            for c in inferred:
                if c not in caps:
                    caps.append(c)
            if rank[risk] > rank[base_risk]:
                base_risk = risk
    if not matched_known:
        return ["unknown"], "LOW", False
    return caps, base_risk, True


def _extract_servers_map(doc: dict[str, Any]) -> dict[str, Any]:
    for key in ("mcpServers", "servers"):
        val = doc.get(key)
        if isinstance(val, dict):
            return val
    return {}


def audit_config_data(
    doc: dict[str, Any],
    *,
    source_label: str = "<memory>",
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Statically inspect an MCP configuration dictionary without launching any process."""
    scanner = redactor or SecretRedactor()
    servers_map = _extract_servers_map(doc)

    results: list[dict[str, Any]] = []
    total_secrets = 0
    high_risk = 0
    unauth_remote = 0
    cmd_wrappers = 0

    for name, raw_cfg in servers_map.items():
        if not isinstance(raw_cfg, dict):
            continue
        command = str(raw_cfg.get("command") or "")
        args = [str(a) for a in (raw_cfg.get("args") or []) if a is not None]
        url = str(raw_cfg.get("url") or raw_cfg.get("serverUrl") or "")
        env = raw_cfg.get("env") if isinstance(raw_cfg.get("env"), dict) else {}
        headers = raw_cfg.get("headers") if isinstance(raw_cfg.get("headers"), dict) else {}

        transport = "remote-http" if url else "stdio"
        caps, risk, is_known = _infer_capabilities(str(name), command, args, url)
        findings: list[str] = []
        server_secrets = 0

        if not is_known:
            findings.append(
                "Unknown server package (static scan cannot enumerate runtime tools; run `mcp-gate inspect`)"
            )

        # 1. Plaintext secrets in env / args / headers (NEVER store raw secret values!)
        for env_k, env_v in env.items():
            if not isinstance(env_v, str) or not env_v.strip():
                continue
            val = env_v.strip()
            if val.startswith("${") or val.startswith("$"):
                continue  # Environment variable indirection, not plaintext
            hits = scanner.scan_text(val, channel="config_env")
            if hits:
                server_secrets += len(hits)
                kinds = ",".join(sorted({f"{h.kind}:{h.hmac_id}" for h in hits}))
                findings.append(f"Plaintext secret in env.{env_k} ({kinds})")
            elif any(hint in str(env_k).upper() for hint in SECRET_ENV_KEY_HINTS) and len(val) >= 12:
                server_secrets += 1
                findings.append(f"Possible hardcoded credential in env.{env_k} (len={len(val)})")

        for idx, arg in enumerate(args):
            hits = scanner.scan_text(arg, channel="config_arg")
            if hits:
                server_secrets += len(hits)
                kinds = ",".join(sorted({f"{h.kind}:{h.hmac_id}" for h in hits}))
                findings.append(f"Plaintext secret in args[{idx}] ({kinds})")

        for hk, hv in headers.items():
            if isinstance(hv, str):
                hits = scanner.scan_text(hv, channel="config_header")
                if hits:
                    server_secrets += len(hits)
                    kinds = ",".join(sorted({f"{h.kind}:{h.hmac_id}" for h in hits}))
                    findings.append(f"Plaintext secret in header '{hk}' ({kinds})")

        # 2. Remote URL auth & transport security
        if url:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            is_local = host in ("127.0.0.1", "localhost", "::1")
            if parsed.scheme == "http" and not is_local:
                findings.append("Unencrypted remote http:// MCP endpoint (use https://)")
                risk = "HIGH"
            has_auth = any(
                k.lower() in ("authorization", "x-api-key", "api-key") for k in headers
            )
            if not has_auth and not is_local:
                unauth_remote += 1
                findings.append("Remote MCP endpoint has no static Authorization/API-Key header configured")
                if risk == "LOW":
                    risk = "MEDIUM"

        # 3. Windows .cmd / npx wrapper notice
        cmd_base = os.path.basename(command).lower()
        if cmd_base in ("npx", "npx.cmd", "cmd", "cmd.exe") or cmd_base.endswith((".cmd", ".bat")):
            cmd_wrappers += 1
            findings.append("Uses npx/batch wrapper (on Windows prefer direct `node <cli>.js` when wrapping)")

        # 4. Elevate risk when secrets or shell-exec are present
        if server_secrets > 0 or "shell-exec" in caps:
            risk = "HIGH"

        if risk == "HIGH":
            high_risk += 1
        total_secrets += server_secrets

        results.append(
            {
                "name": str(name),
                "source": source_label,
                "transport": transport,
                "command": command or url,
                "inferred_capabilities": caps,
                "capability_confidence": "heuristic" if is_known else "unknown",
                "risk_level": risk,
                "plaintext_secrets": server_secrets,
                "findings": findings,
            }
        )

    return {
        "sources": [source_label],
        "summary": {
            "server_count": len(results),
            "high_risk_servers": high_risk,
            "plaintext_secrets_found": total_secrets,
            "unauthenticated_remote_servers": unauth_remote,
            "cmd_wrapper_servers": cmd_wrappers,
        },
        "servers": results,
    }


def audit_config_files(paths: list[str | Path]) -> dict[str, Any]:
    redactor = SecretRedactor()
    combined_servers: list[dict[str, Any]] = []
    sources: list[str] = []
    totals = {
        "server_count": 0,
        "high_risk_servers": 0,
        "plaintext_secrets_found": 0,
        "unauthenticated_remote_servers": 0,
        "cmd_wrapper_servers": 0,
    }
    for p in paths:
        path_obj = Path(p)
        data = json.loads(path_obj.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        res = audit_config_data(data, source_label=str(path_obj), redactor=redactor)
        sources.append(str(path_obj))
        combined_servers.extend(res["servers"])
        for k in totals:
            totals[k] += res["summary"][k]

    return {"sources": sources, "summary": totals, "servers": combined_servers}


def format_config_audit_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "mcp-gate audit-config (static scan — zero servers launched)",
        "-" * 78,
        f"Servers scanned         : {s['server_count']}",
        f"High-risk servers       : {s['high_risk_servers']}",
        f"Plaintext secrets found : {s['plaintext_secrets_found']}",
        f"Unauth remote endpoints : {s['unauthenticated_remote_servers']}",
        "-" * 78,
    ]
    for srv in report["servers"]:
        caps = ",".join(srv["inferred_capabilities"])
        lines.append(
            f"[{srv['risk_level']:<6}] {srv['name']} ({srv['transport']} · capabilities={caps})"
        )
        for finding in srv["findings"]:
            lines.append(f"         - {finding}")
    if s["server_count"] == 0:
        lines.append("No MCP servers found in the inspected configuration file(s).")
    return "\n".join(lines)
