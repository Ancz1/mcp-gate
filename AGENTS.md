# AGENTS.md — mcp-gate

Instructions for coding agents (Grok Build, Claude Code, Cursor, Codex CLI, etc.) working on `mcp-gate`.

## Non-Negotiable Invariants (v0.1.x)

1. **Pass-Through by Default**: Only inspect/patch known methods (`tools/call`, `tools/list`, `initialize`, `server/discover`). Never alter `initialize`, `server/discover`, `notifications/*`, `InputRequiredResult`, or `-32022` (`UnsupportedProtocolVersionError`).
2. **In-Place Patching Only**: Never reconstruct JSON-RPC `result` or `error` objects from scratch; preserve all unknown and `2026-07-28` fields (`resultType`, `ttlMs`, `cacheScope`, `icons`, `structuredContent`, `requestState`, `_meta`).
3. **Preserve `isError` Semantics**: Never flip or strip `isError`.
4. **Type-Safe Outbound Redaction & Strictly Reversible Compression**: Redaction MUST run before optional `--compress`. Compression may only touch `result.content[].text` on `tools/call` responses (`wrap --compress`), never drop rows, and satisfy `decode_text(encode_text(x)[0]) == x` byte-for-byte. `structuredContent` is redacted in-place without changing JSON types, array lengths, or keys. Never scan excluded protocol keys (`_meta`, `requestState`, `inputRequests`, `inputResponses`, `cursor`, `progressToken`, `sessionId`, `taskId`).
5. **Stdout Purity**: Proxy diagnostics and logs must ONLY go to `stderr`, NEVER `stdout`.
6. **Single-Writer Concurrency**: `upstream.stdin` and `client.stdout` each have exactly one writer thread fed by bounded queues; `upstream.stderr` is continuously drained by a dedicated thread.
7. **Zero External Runtime Dependencies**: Keep `src/mcp_gate/` strictly on the Python 3.11+ standard library.

## Verification Commands

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m mcp_gate check-policy config/policy.example.json
PYTHONPATH=src python -m mcp_gate audit-config --file examples/sample_mcp_config.json
```

## Module Layout

- `src/mcp_gate/protocol.py` — Era state machine (`UNKNOWN`/`LEGACY`/`MODERN`), protocol version detection, pagination & batch helpers, synthetic blocked response builder.
- `src/mcp_gate/redact.py` — Single-pass combined regex secret redactor with per-session HMAC-SHA256 stable placeholders and recursive `structuredContent` traversal.
- `src/mcp_gate/compress.py` — Strictly reversible (lossless) `encode_text`/`decode_text` codecs (JSON columnar folding + adjacent identical line folding, zero dropped rows).
- `src/mcp_gate/guard.py` — Call-time tool ACL, scoped realpath workspace/sensitive-file firewall, and command-tool shell guardrail.
- `src/mcp_gate/transport.py` — Cross-platform command resolver (Windows `.cmd` safety + `cmd_escape`), bounded line reader (`32MB`), and bounded byte/count queue.
- `src/mcp_gate/audit.py` — Incremental JSONL audit recorder (no raw snippets, POSIX `0600`), summary aggregator, and static HTML dashboard generator.
- `src/mcp_gate/config_audit.py` — Zero-execution static MCP config scanner (`audit-config`).
- `src/mcp_gate/proxy.py` — 5-thread stdio proxy (`inspect` / `wrap`), dual pending tables, graceful drain-on-exit.
- `src/mcp_gate/cli.py` — CLI entrypoints (`audit-config`, `inspect`, `wrap`, `decode`, `check-policy`, `demo-report`).
- `skills/mcp-gate/SKILL.md` — Agent skill for Grok Build, Claude Code, Cursor, and Codex CLI.
