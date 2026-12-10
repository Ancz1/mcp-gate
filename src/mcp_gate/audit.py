"""Incremental JSONL audit recorder (no raw snippets, POSIX 0600) and static HTML report renderer."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import sys
import threading
from typing import Any

from . import __version__

# Strict field allowlist for audit events so raw payload snippets can never leak to disk.
ALLOWED_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "ts",
        "event",
        "mode",
        "direction",
        "method",
        "tool",
        "kind",
        "channel",
        "hmac_id",
        "matched_length",
        "line_no",
        "policy",
        "reason",
        "param",
        "bytes",
        "ms",
        "era",
        "protocol_version",
        "tools_count",
        "has_next_cursor",
        "discarded_bytes",
        "bytes_before",
        "bytes_after",
        "saved_bytes",
        "applied",
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def open_secure_file(path: str | Path) -> Any:
    """Open a report file for writing with atomic 0600 permissions on POSIX.

    Note: On Windows (NTFS), POSIX chmod bits do not enforce 0600 semantics; access
    control relies on user-profile directory ACLs.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
        fd = os.open(str(target), flags, 0o600)
        os.chmod(str(target), 0o600)
        return os.fdopen(fd, "w", encoding="utf-8")
    return target.open("w", encoding="utf-8")


class AuditRecorder:
    """Thread-safe incremental JSONL audit writer and in-memory telemetry aggregator."""

    def __init__(
        self,
        *,
        mode: str,
        report_path: str | Path | None = None,
    ) -> None:
        self.mode = mode
        self.report_path = Path(report_path) if report_path else None
        self.started_at = utc_now_iso()
        self._lock = threading.Lock()
        self._fh: Any | None = None
        if self.report_path is not None:
            self._fh = open_secure_file(self.report_path)

        self.events: list[dict[str, Any]] = []
        self.era: str = "UNKNOWN"
        self.protocol_version: str | None = None
        self.messages_client_to_server: int = 0
        self.messages_server_to_client: int = 0
        self.bytes_client_to_server: int = 0
        self.bytes_server_to_client: int = 0
        self.tools_listed_total: int = 0
        self.tools_list_pages: int = 0
        self.tools_list_bytes: int = 0
        self.non_json_stdout_lines: int = 0
        self.oversized_lines_discarded: int = 0
        self.batch_events: int = 0
        self.slow_consumer_warnings: int = 0
        self.tool_call_counts: Counter[str] = Counter()
        self.blocked_counts: Counter[str] = Counter()
        self.redaction_counts: Counter[str] = Counter()
        self.redaction_channels: Counter[str] = Counter()
        self.max_tool_response_bytes: int = 0
        self.compress_bytes_before: int = 0
        self.compress_bytes_after: int = 0
        self.compress_applied: bool = False
        self.compressed_messages: int = 0

    def record_event(self, event: str, **fields: Any) -> dict[str, Any]:
        clean: dict[str, Any] = {"ts": utc_now_iso(), "event": event, "mode": self.mode}
        for k, v in fields.items():
            if k in ALLOWED_EVENT_FIELDS and v is not None:
                clean[k] = v
        with self._lock:
            self.events.append(clean)
            if self._fh is not None:
                self._fh.write(json.dumps(clean, ensure_ascii=False) + "\n")
                self._fh.flush()
                try:
                    os.fsync(self._fh.fileno())
                except OSError:
                    pass
        return clean

    def note_client_message(self, byte_len: int) -> None:
        with self._lock:
            self.messages_client_to_server += 1
            self.bytes_client_to_server += byte_len

    def note_server_message(self, byte_len: int) -> None:
        with self._lock:
            self.messages_server_to_client += 1
            self.bytes_server_to_client += byte_len

    def note_tool_call(self, tool_name: str) -> None:
        with self._lock:
            self.tool_call_counts[tool_name] += 1

    def note_tool_response_bytes(self, byte_len: int) -> None:
        with self._lock:
            if byte_len > self.max_tool_response_bytes:
                self.max_tool_response_bytes = byte_len

    def note_tools_list_page(self, tools_count: int, byte_len: int, has_next: bool) -> None:
        with self._lock:
            self.tools_list_pages += 1
            self.tools_listed_total += tools_count
            self.tools_list_bytes += byte_len
        self.record_event(
            "tools_list_page",
            tools_count=tools_count,
            bytes=byte_len,
            has_next_cursor=has_next,
        )

    def note_blocked(self, tool: str, policy: str, reason: str, param: str = "") -> None:
        with self._lock:
            self.blocked_counts[policy] += 1
        self.record_event(
            "guard_blocked",
            tool=tool,
            policy=policy,
            reason=reason,
            param=param or None,
        )

    def note_redaction(
        self,
        *,
        kind: str,
        hmac_id: str,
        matched_length: int,
        line_no: int,
        channel: str,
        tool: str | None = None,
    ) -> None:
        with self._lock:
            self.redaction_counts[kind] += 1
            self.redaction_channels[channel] += 1
        self.record_event(
            "secret_detected" if self.mode == "inspect" else "secret_redacted",
            kind=kind,
            hmac_id=hmac_id,
            matched_length=matched_length,
            line_no=line_no,
            channel=channel,
            tool=tool,
        )

    def note_non_json_stdout(self, byte_len: int) -> None:
        with self._lock:
            self.non_json_stdout_lines += 1
        self.record_event("non_json_stdout", bytes=byte_len)

    def note_oversized_line(self, direction: str, discarded_bytes: int) -> None:
        with self._lock:
            self.oversized_lines_discarded += 1
        self.record_event(
            "line_too_large", direction=direction, discarded_bytes=discarded_bytes
        )

    def note_batch(self, action: str, byte_len: int) -> None:
        with self._lock:
            self.batch_events += 1
        self.record_event("jsonrpc_batch", reason=action, bytes=byte_len)

    def note_slow_consumer(self, direction: str, wait_ms: float) -> None:
        with self._lock:
            self.slow_consumer_warnings += 1
        self.record_event("slow_consumer", direction=direction, ms=round(wait_ms, 1))

    def note_compression(
        self,
        *,
        before_bytes: int,
        after_bytes: int,
        applied: bool,
        tool: str | None = None,
    ) -> None:
        with self._lock:
            self.compress_bytes_before += before_bytes
            self.compress_bytes_after += after_bytes
            if applied and after_bytes < before_bytes:
                self.compress_applied = True
                self.compressed_messages += 1
        if after_bytes < before_bytes:
            saved = before_bytes - after_bytes
            self.record_event(
                "payload_compressed" if applied else "compression_simulated",
                tool=tool,
                bytes_before=before_bytes,
                bytes_after=after_bytes,
                saved_bytes=saved,
                applied=applied,
            )

    def set_protocol_info(self, era: str, version: str | None) -> None:
        with self._lock:
            self.era = era
            self.protocol_version = version

    def summary(self) -> dict[str, Any]:
        with self._lock:
            est_tools_tokens = round(self.tools_list_bytes / 4.0)
            est_outbound_tokens = round(self.bytes_server_to_client / 4.0)
            saved_bytes = max(0, self.compress_bytes_before - self.compress_bytes_after)
            est_saved_tokens = round(saved_bytes / 4.0)
            return {
                "mode": self.mode,
                "started_at": self.started_at,
                "finished_at": utc_now_iso(),
                "era": self.era,
                "protocol_version": self.protocol_version,
                "messages": {
                    "client_to_server": self.messages_client_to_server,
                    "server_to_client": self.messages_server_to_client,
                },
                "bytes": {
                    "client_to_server": self.bytes_client_to_server,
                    "server_to_client": self.bytes_server_to_client,
                    "tools_list_bytes": self.tools_list_bytes,
                    "max_tool_response_bytes": self.max_tool_response_bytes,
                },
                "estimated_tokens": {
                    "heuristic": "bytes / 4 (approximate)",
                    "tools_list": est_tools_tokens,
                    "server_to_client_total": est_outbound_tokens,
                },
                "tools": {
                    "listed_total": self.tools_listed_total,
                    "list_pages": self.tools_list_pages,
                    "call_counts": dict(self.tool_call_counts),
                },
                "security": {
                    "blocked_total": sum(self.blocked_counts.values()),
                    "blocked_by_policy": dict(self.blocked_counts),
                    "secrets_total": sum(self.redaction_counts.values()),
                    "secrets_by_kind": dict(self.redaction_counts),
                    "secrets_by_channel": dict(self.redaction_channels),
                },
                "transport_health": {
                    "non_json_stdout_lines": self.non_json_stdout_lines,
                    "oversized_lines_discarded": self.oversized_lines_discarded,
                    "batch_events": self.batch_events,
                    "slow_consumer_warnings": self.slow_consumer_warnings,
                },
                "compression": {
                    "applied": self.compress_applied,
                    "messages": self.compressed_messages,
                    "bytes_before": self.compress_bytes_before,
                    "bytes_after": self.compress_bytes_after,
                    "saved_bytes": saved_bytes,
                    "est_saved_tokens": est_saved_tokens,
                },
                "event_count": len(self.events),
            }

    def format_terminal_summary(self) -> str:
        s = self.summary()
        comp = s["compression"]
        lines = [
            f"[mcp-gate:{s['mode']}] Session Audit Summary",
            f"  Protocol      : era={s['era']} version={s['protocol_version'] or 'unknown'}",
            f"  Messages      : C->S {s['messages']['client_to_server']} ({s['bytes']['client_to_server']} B) | "
            f"S->C {s['messages']['server_to_client']} ({s['bytes']['server_to_client']} B, ~{s['estimated_tokens']['server_to_client_total']} est. tok)",
            f"  Tools listed  : {s['tools']['listed_total']} across {s['tools']['list_pages']} page(s) "
            f"({s['bytes']['tools_list_bytes']} B, ~{s['estimated_tokens']['tools_list']} est. tok)",
            f"  Guard blocks  : {s['security']['blocked_total']} {s['security']['blocked_by_policy'] or ''}".rstrip(),
            f"  Secrets found : {s['security']['secrets_total']} {s['security']['secrets_by_kind'] or ''}".rstrip(),
            f"  Health alerts : non_json={s['transport_health']['non_json_stdout_lines']} "
            f"oversized={s['transport_health']['oversized_lines_discarded']} "
            f"batches={s['transport_health']['batch_events']}",
        ]
        if comp["bytes_before"] > 0:
            pct = (comp["saved_bytes"] / comp["bytes_before"]) * 100.0
            mode_tag = "applied" if comp["applied"] else "simulated"
            lines.append(
                f"  Compression   : {mode_tag} {comp['bytes_before']} B -> {comp['bytes_after']} B "
                f"(-{comp['saved_bytes']} B / -{pct:.1f}%, ~{comp['est_saved_tokens']} est. tok saved)"
            )
        return "\n".join(lines)

    def write_summary_json(self, path: str | Path) -> Path:
        target = Path(path)
        with open_secure_file(target) as fh:
            json.dump(self.summary(), fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        return target

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.flush()
                    self._fh.close()
                finally:
                    self._fh = None


def render_audit_html(
    *,
    session_summary: dict[str, Any],
    events: list[dict[str, Any]],
    config_audit: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained HTML dashboard using ONLY safe counters and metadata (zero raw payloads)."""
    sec = session_summary["security"]
    tx = session_summary["transport_health"]
    msgs = session_summary["messages"]
    b = session_summary["bytes"]
    tok = session_summary["estimated_tokens"]
    comp = session_summary.get("compression") or {
        "applied": False,
        "messages": 0,
        "bytes_before": 0,
        "bytes_after": 0,
        "saved_bytes": 0,
        "est_saved_tokens": 0,
    }
    comp_pct = (
        round((comp["saved_bytes"] / comp["bytes_before"]) * 100.0, 1)
        if comp.get("bytes_before")
        else 0.0
    )
    comp_state_key = "comp_applied" if comp.get("applied") else "comp_sim"

    # Build safe event rows (strictly metadata only)
    event_rows = []
    for ev in events[:200]:
        ev_type = str(ev.get("event", ""))
        badge_cls = (
            "block"
            if ev_type == "guard_blocked"
            else "warn"
            if ev_type in ("secret_redacted", "secret_detected", "non_json_stdout", "line_too_large")
            else "ok"
        )
        detail_parts = []
        for k in ("tool", "policy", "reason", "kind", "channel", "hmac_id", "matched_length", "line_no", "bytes", "bytes_before", "bytes_after", "saved_bytes", "tools_count"):
            if k in ev and ev[k] is not None:
                detail_parts.append(f"{k}={ev[k]}")
        event_rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(ev.get('ts', '')))}</code></td>"
            f"<td><span class='pill {badge_cls}'>{html.escape(ev_type)}</span></td>"
            f"<td><code>{html.escape(' · '.join(detail_parts) or '—')}</code></td>"
            "</tr>"
        )

    config_section = ""
    if config_audit:
        srv_rows = []
        for srv in config_audit.get("servers", []):
            risk = str(srv.get("risk_level", "LOW"))
            r_cls = "block" if risk == "HIGH" else "warn" if risk == "MEDIUM" else "ok"
            caps = ", ".join(srv.get("inferred_capabilities", [])) or "unknown"
            findings = "; ".join(srv.get("findings", [])) or "None"
            srv_rows.append(
                "<tr>"
                f"<td><code>{html.escape(str(srv.get('name', '')))}</code></td>"
                f"<td>{html.escape(str(srv.get('transport', '')))}</td>"
                f"<td><code>{html.escape(caps)}</code></td>"
                f"<td><span class='pill {r_cls}'>{html.escape(risk)}</span></td>"
                f"<td>{html.escape(findings)}</td>"
                "</tr>"
            )
        cs = config_audit.get("summary", {})
        config_section = f"""
        <section class="panel">
          <div class="panel-head">
            <h2><span data-i18n="cfg_title">Static Config Audit</span> (<code>mcp-gate audit-config</code>)</h2>
            <span class="muted" data-i18n-tpl="cfg_meta" data-s="{cs.get('server_count', 0)}" data-h="{cs.get('high_risk_servers', 0)}" data-p="{cs.get('plaintext_secrets_found', 0)}">Zero processes launched · {cs.get('server_count', 0)} servers · {cs.get('high_risk_servers', 0)} high-risk · {cs.get('plaintext_secrets_found', 0)} plaintext secrets detected</span>
          </div>
          <table>
            <thead>
              <tr>
                <th data-i18n="th_server">Server</th>
                <th data-i18n="th_transport">Transport</th>
                <th data-i18n="th_caps">Inferred Capabilities (Heuristic)</th>
                <th data-i18n="th_risk">Risk</th>
                <th data-i18n="th_findings">Findings</th>
              </tr>
            </thead>
            <tbody>{''.join(srv_rows)}</tbody>
          </table>
        </section>
        """

    secrets_bars = []
    max_sec = max(sec["secrets_by_kind"].values(), default=1)
    for kind, count in sorted(sec["secrets_by_kind"].items(), key=lambda x: -x[1]):
        pct = max(10, int((count / max_sec) * 100))
        secrets_bars.append(
            f"<div class='bar-row'><span><code>{html.escape(kind)}</code></span>"
            f"<div class='bar-track'><div class='bar-fill warn-fill' style='width:{pct}%'></div></div>"
            f"<strong>{count}</strong></div>"
        )

    policy_bars = []
    max_blk = max(sec["blocked_by_policy"].values(), default=1)
    for pol, count in sorted(sec["blocked_by_policy"].items(), key=lambda x: -x[1]):
        pct = max(10, int((count / max_blk) * 100))
        policy_bars.append(
            f"<div class='bar-row'><span><code>{html.escape(pol)}</code></span>"
            f"<div class='bar-track'><div class='bar-fill block-fill' style='width:{pct}%'></div></div>"
            f"<strong>{count}</strong></div>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>mcp-gate v{html.escape(__version__)} — Security &amp; Protocol Audit Report</title>
  <style>
    :root {{
      --bg: #080d14;
      --surface: #0f1724;
      --surface-2: #142033;
      --border: #22324a;
      --text: #e8effa;
      --muted: #8ea3c1;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --block: #ef4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: radial-gradient(circle at top right, #13233a 0%, var(--bg) 52%);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
      line-height: 1.5;
    }}
    header {{
      border-bottom: 1px solid var(--border);
      background: rgba(10, 16, 26, 0.9);
      padding: 16px 24px;
    }}
    .header-inner {{
      max-width: 1180px; margin: 0 auto;
      display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
    }}
    h1 {{ margin: 0; font-size: 18px; }}
    .sub {{ margin: 2px 0 0; font-size: 12px; color: var(--muted); }}
    .nav {{ display: flex; gap: 10px; align-items: center; }}
    .chip {{
      font-size: 12px; padding: 5px 11px; border-radius: 999px;
      border: 1px solid var(--border); background: var(--surface);
      color: var(--text); text-decoration: none;
    }}
    .chip.accent {{ background: rgba(56,189,248,0.14); color: var(--accent); border-color: rgba(56,189,248,0.35); }}
    .lang-btn {{
      font-size: 12px; padding: 5px 11px; border-radius: 999px;
      border: 1px solid rgba(56,189,248,0.45); background: var(--surface-2);
      color: var(--accent); cursor: pointer; font-weight: 600;
    }}
    .lang-btn:hover {{ filter: brightness(1.12); }}
    main {{ max-width: 1180px; margin: 22px auto 42px; padding: 0 24px; display: grid; gap: 18px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(215px, 1fr)); gap: 14px; }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 15px 16px;
    }}
    .kpi .label {{ font-size: 12px; color: var(--muted); }}
    .kpi .val {{ font-size: 24px; font-weight: 800; margin-top: 4px; }}
    .kpi .meta {{ font-size: 12px; color: var(--muted); margin-top: 3px; }}
    .split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    @media (max-width: 880px) {{ .split {{ grid-template-columns: 1fr; }} }}
    .panel {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 18px 20px;
    }}
    .panel-head {{
      display: flex; justify-content: space-between; align-items: baseline;
      gap: 12px; flex-wrap: wrap; margin-bottom: 12px;
    }}
    h2 {{ margin: 0; font-size: 15px; }}
    .muted {{ font-size: 12px; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ color: var(--muted); font-size: 12px; font-weight: 600; }}
    .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; display: inline-block; }}
    .ok {{ background: rgba(34,197,94,0.16); color: #4ade80; }}
    .warn {{ background: rgba(245,158,11,0.16); color: #fbbf24; }}
    .block {{ background: rgba(239,68,68,0.16); color: #f87171; }}
    .bar-row {{
      display: grid; grid-template-columns: 160px 1fr 34px; gap: 10px;
      align-items: center; margin: 8px 0; font-size: 12px;
    }}
    .bar-track {{
      height: 8px; background: #091019; border: 1px solid var(--border);
      border-radius: 999px; overflow: hidden;
    }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .warn-fill {{ background: linear-gradient(90deg, #f59e0b, #fbbf24); }}
    .block-fill {{ background: linear-gradient(90deg, #ef4444, #f87171); }}
    .notice {{
      font-size: 12px; color: var(--muted); padding: 10px 14px;
      border-radius: 10px; background: #0a121e; border: 1px solid var(--border);
    }}
  </style>
</head>
<body>
  <header>
    <div class="header-inner">
      <div>
        <h1>mcp-gate <span style="color:var(--accent);font-weight:500;">v{html.escape(__version__)}</span> — <span data-i18n="title_sub">Call-Time Security &amp; Audit Report</span></h1>
        <p class="sub"><span data-i18n="proto_lbl">Protocol</span>: {html.escape(str(session_summary['era']))} ({html.escape(str(session_summary['protocol_version'] or 'unknown'))}) · <span data-i18n="gen_note">Generated by Python engine (zero raw payload snippets stored)</span></p>
      </div>
      <div class="nav">
        <button id="langToggle" class="lang-btn" type="button">简体中文</button>
        <span class="chip accent"><span data-i18n="mode_lbl">Mode</span>: {html.escape(str(session_summary['mode']))}</span>
        <a class="chip" href="https://github.com/Ancz1/mcp-gate" target="_blank" rel="noreferrer">GitHub Repo</a>
        <a class="chip" href="https://github.com/Ancz1" target="_blank" rel="noreferrer">@Ancz1</a>
      </div>
    </div>
  </header>
  <main>
    <section class="kpis">
      <div class="kpi">
        <div class="label" data-i18n="kpi_blocks">Call-Time Blocks (Firewall)</div>
        <div class="val" style="color:#f87171;">{sec['blocked_total']}</div>
        <div class="meta" data-i18n="kpi_blocks_sub">Stopped before upstream execution</div>
      </div>
      <div class="kpi">
        <div class="label" data-i18n="kpi_secrets">Boundary Secrets Caught</div>
        <div class="val" style="color:#fbbf24;">{sec['secrets_total']}</div>
        <div class="meta"><span data-i18n="channels_lbl">Channels</span>: {html.escape(json.dumps(sec['secrets_by_channel']))}</div>
      </div>
      <div class="kpi">
        <div class="label" data-i18n="kpi_traffic">Observed Traffic &amp; Est. Tokens</div>
        <div class="val">{msgs['client_to_server'] + msgs['server_to_client']} <span data-i18n="msgs_unit">msgs</span></div>
        <div class="meta">{b['server_to_client']:,} B <span data-i18n="outbound_lbl">outbound</span> (~{tok['server_to_client_total']:,} <span data-i18n="est_tok">est. tok</span>)</div>
      </div>
      <div class="kpi">
        <div class="label" data-i18n="kpi_health">Protocol &amp; Pipe Health</div>
        <div class="val" style="color:#4ade80;">{session_summary['era']}</div>
        <div class="meta">non-JSON: {tx['non_json_stdout_lines']} · batches: {tx['batch_events']} · oversized: {tx['oversized_lines_discarded']}</div>
      </div>
      <div class="kpi">
        <div class="label" data-i18n="kpi_comp">Reversible Compression</div>
        <div class="val" style="color:var(--accent);">-{comp_pct}%</div>
        <div class="meta"><span data-i18n="{comp_state_key}">{'applied' if comp.get('applied') else 'simulated'}</span> · -{comp['saved_bytes']:,} B (~{comp['est_saved_tokens']:,} <span data-i18n="est_tok">est. tok</span>)</div>
      </div>
    </section>

    {config_section}

    <div class="split">
      <section class="panel">
        <div class="panel-head"><h2 data-i18n="chart_secrets">Secrets Redacted / Detected by Pattern</h2></div>
        {''.join(secrets_bars) or '<p class="muted" data-i18n="no_secrets">No known secret patterns matched.</p>'}
      </section>
      <section class="panel">
        <div class="panel-head"><h2 data-i18n="chart_blocks">Call-Time Firewall Blocks by Policy</h2></div>
        {''.join(policy_bars) or '<p class="muted" data-i18n="no_blocks">No tool calls blocked.</p>'}
      </section>
    </div>

    <section class="panel">
      <div class="panel-head">
        <h2 data-i18n="stream_title">Session Audit Event Stream</h2>
        <span class="muted" data-i18n="stream_sub">Strict metadata allowlist — zero raw secrets, snippets, or file contents</span>
      </div>
      <table>
        <thead><tr><th data-i18n="th_ts">Timestamp (UTC)</th><th data-i18n="th_event">Event</th><th data-i18n="th_meta">Metadata</th></tr></thead>
        <tbody>{''.join(event_rows) or '<tr><td colspan="3" data-i18n="no_events">No events recorded.</td></tr>'}</tbody>
      </table>
    </section>

    <div class="notice">
      <strong data-i18n="limits_head">Scope &amp; Honest Limits:</strong>
      <span data-i18n="limits_body">Call-time rules are a guardrail (not an OS sandbox). Secret redaction covers built-in known patterns + user-configured regexes using per-session HMAC-SHA256 placeholders. Token figures are approximate (bytes / 4).</span>
    </div>
  </main>
  <script>
    const I18N = {{
      en: {{
        btn: "简体中文",
        title_sub: "Call-Time Security & Audit Report",
        proto_lbl: "Protocol",
        gen_note: "Generated by Python engine (zero raw payload snippets stored)",
        mode_lbl: "Mode",
        kpi_blocks: "Call-Time Blocks (Firewall)",
        kpi_blocks_sub: "Stopped before upstream execution",
        kpi_secrets: "Boundary Secrets Caught",
        channels_lbl: "Channels",
        kpi_traffic: "Observed Traffic & Est. Tokens",
        msgs_unit: "msgs",
        outbound_lbl: "outbound",
        est_tok: "est. tok",
        kpi_health: "Protocol & Pipe Health",
        kpi_comp: "Reversible Compression",
        comp_applied: "applied (lossless)",
        comp_sim: "simulated (inspect)",
        cfg_title: "Static Config Audit",
        th_server: "Server",
        th_transport: "Transport",
        th_caps: "Inferred Capabilities (Heuristic)",
        th_risk: "Risk",
        th_findings: "Findings",
        chart_secrets: "Secrets Redacted / Detected by Pattern",
        chart_blocks: "Call-Time Firewall Blocks by Policy",
        no_secrets: "No known secret patterns matched.",
        no_blocks: "No tool calls blocked.",
        stream_title: "Session Audit Event Stream",
        stream_sub: "Strict metadata allowlist — zero raw secrets, snippets, or file contents",
        th_ts: "Timestamp (UTC)",
        th_event: "Event",
        th_meta: "Metadata",
        no_events: "No events recorded.",
        limits_head: "Scope & Honest Limits:",
        limits_body: "Call-time rules are a guardrail (not an OS sandbox). Secret redaction covers built-in known patterns + user-configured regexes using per-session HMAC-SHA256 placeholders. Token figures are approximate (bytes / 4).",
        cfg_meta: (s, h, p) => `Zero processes launched · ${{s}} servers · ${{h}} high-risk · ${{p}} plaintext secrets detected`
      }},
      zh: {{
        btn: "English",
        title_sub: "调用边界安全与审计报告",
        proto_lbl: "协议代际",
        gen_note: "由 Python 真实引擎直出（绝不存储任何原始返回片段或明文密钥）",
        mode_lbl: "运行模式",
        kpi_blocks: "调用前拦截次数（防火墙）",
        kpi_blocks_sub: "在上游 MCP Server 执行前已阻断",
        kpi_secrets: "边界捕获的敏感凭证",
        channels_lbl: "捕获通道",
        kpi_traffic: "观测流量与估算 Token",
        msgs_unit: "条消息",
        outbound_lbl: "出站",
        est_tok: "估算 tok",
        kpi_health: "协议与管道健康度",
        kpi_comp: "可逆压缩（零丢行）",
        comp_applied: "已启用（完全可逆）",
        comp_sim: "模拟测算（只读）",
        cfg_title: "静态配置安全扫描",
        th_server: "服务名",
        th_transport: "传输方式",
        th_caps: "启发式推断能力",
        th_risk: "风险等级",
        th_findings: "风险与提示项",
        chart_secrets: "敏感凭证脱敏 / 检出分布",
        chart_blocks: "调用前防火墙策略拦截分布",
        no_secrets: "未命中已知敏感凭证模式。",
        no_blocks: "未触发调用拦截。",
        stream_title: "会话审计事件流",
        stream_sub: "严格元数据白名单 — 不含任何明文密钥、返回片段或文件内容",
        th_ts: "时间戳 (UTC)",
        th_event: "事件类型",
        th_meta: "元数据详情",
        no_events: "暂无审计事件。",
        limits_head: "能力边界与诚实说明：",
        limits_body: "调用前策略属于应用层护栏（并非操作系统沙箱）。脱敏覆盖 12 类内置常见凭证模式及用户自定义正则，并使用会话级加盐 HMAC-SHA256 稳定占位符。Token 数量为字节启发式估算（bytes / 4）。",
        cfg_meta: (s, h, p) => `零子进程启动 · 共扫描 ${{s}} 个服务 · ${{h}} 个高风险 · 发现 ${{p}} 处明文凭证`
      }}
    }};

    function applyLang(lang) {{
      const dict = I18N[lang] || I18N.en;
      document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
      document.getElementById("langToggle").textContent = dict.btn;
      document.querySelectorAll("[data-i18n]").forEach((el) => {{
        const key = el.getAttribute("data-i18n");
        if (dict[key]) el.textContent = dict[key];
      }});
      document.querySelectorAll("[data-i18n-tpl='cfg_meta']").forEach((el) => {{
        el.textContent = dict.cfg_meta(el.dataset.s, el.dataset.h, el.dataset.p);
      }});
      try {{ localStorage.setItem("mcp_gate_lang", lang); }} catch (_) {{}}
    }}

    const urlLang = new URLSearchParams(window.location.search).get("lang");
    let currentLang = urlLang === "zh" ? "zh" : (urlLang === "en" ? "en" : (localStorage.getItem("mcp_gate_lang") || "en"));
    applyLang(currentLang);
    document.getElementById("langToggle").addEventListener("click", () => {{
      currentLang = currentLang === "en" ? "zh" : "en";
      applyLang(currentLang);
    }});
  </script>
</body>
</html>
"""
