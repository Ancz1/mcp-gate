---
name: mcp-gate
description: Harden, audit, and wrap Model Context Protocol (MCP) stdio servers using mcp-gate call-time firewall rules, boundary secret redaction, and reversible payload compression. Use when configuring MCP servers in Grok Build, Claude Code, Cursor, or Codex CLI, auditing ~/.claude.json or ~/.cursor/mcp.json, or debugging noisy stdio servers.
---

# mcp-gate Skill

Use `mcp-gate` as a zero-dependency call-time security gateway and read-only auditor around local stdio MCP servers.

## Recommended Rollout Workflow

### 1. Audit MCP Client Configs First (Zero Subprocesses)

Inspect client MCP configs statically before launching or modifying any server:

```bash
mcp-gate audit-config --claude ~/.claude.json --cursor ~/.cursor/mcp.json --grok ~/.grok/mcp.json
```

Look for:
- Plaintext API keys / DB URIs inside `env` blocks or URLs
- Remote `http://` endpoints without TLS or static auth headers
- Windows `.cmd` / `npx` wrappers (prefer direct `node <cli>.js` invocation when possible, or pass `--allow-cmd-wrapper` only after verifying no `%` or cmd metacharacters exist)

### 2. Observe Read-Only (`inspect` — Zero Byte Mutation)

Test traffic, pagination, protocol era (`2024-11-05` to `2026-07-28`), boundary credential exposure, and potential lossless compression savings without changing a single byte on the wire:

```bash
mcp-gate inspect --report session.jsonl --html-out report.html -- node /path/to/mcp-server.js
```

### 3. Enforce Firewall & Outbound Redaction (`wrap`)

Wrap noisy or high-risk MCP servers (`filesystem`, `postgres`, `github`, shell helpers) in `mcp.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-gate",
      "args": [
        "wrap",
        "--compress",
        "--root", "/path/to/workspace",
        "--policy", "/path/to/policy.json",
        "--",
        "node", "/path/to/server-filesystem/dist/index.js", "/path/to/workspace"
      ]
    }
  }
}
```

Pass `--compress` only when the downstream LLM or toolchain benefits from compact columnar arrays (`_format: "mcp-gate-columnar-v1"`) and folded identical log runs (`[... N identical lines ...]`). All `v0.1.1+` compression transforms are 100% lossless (`decode_text(encode_text(x)[0]) == x`) and run **after** secret redaction. Restore any compressed payload byte-for-byte from the CLI with `mcp-gate decode --file payload.txt` (or via stdin).

## Safety & Protocol Invariants

- Never bypass workspace boundary or sensitive-path blocks (`~/.ssh`, `.env`, `~/.aws/credentials`) without updating explicit policy rules and running `mcp-gate check-policy <policy.json>`.
- Leave `initialize`, `server/discover`, `InputRequiredResult`, `-32022`, and `structuredContent` types untouched.
- Never print proxy diagnostics to `stdout`; keep `stdout` strictly reserved for MCP JSON-RPC frames.
