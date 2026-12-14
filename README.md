# mcp-gate

[![CI](https://github.com/Ancz1/mcp-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Ancz1/mcp-gate/actions/workflows/ci.yml)
[![Audit Report Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-38bdf8?style=flat)](https://ancz1.github.io/mcp-gate/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Zero-dependency call-time security gateway and read-only auditor for Model Context Protocol (MCP) stdio servers.**

Sits cleanly between your MCP client (**Grok Build**, **Claude Code**, **Cursor**, **Codex CLI**) and any local stdio MCP server — stopping dangerous tool parameters **before** execution and scrubbing leaked credentials **before** they ever enter the client process, history, or LLM context.

```text
$ mcp-gate audit-config --file examples/sample_mcp_config.json
mcp-gate audit-config (static scan — zero servers launched)
------------------------------------------------------------------------------
Servers scanned         : 6
High-risk servers       : 4
Plaintext secrets found : 2
Unauth remote endpoints : 1
------------------------------------------------------------------------------
[MEDIUM] filesystem (stdio · capabilities=filesystem)
         - Uses npx/batch wrapper (on Windows prefer direct `node <cli>.js` when wrapping)
[HIGH  ] github (stdio · capabilities=vcs,network)
         - Plaintext secret in env.GITHUB_PERSONAL_ACCESS_TOKEN (GITHUB_TOKEN:5313b1)
[HIGH  ] prod-postgres (stdio · capabilities=database)
         - Plaintext secret in env.DATABASE_URL (DB_URI_SECRET:74c284)
[HIGH  ] playwright (stdio · capabilities=browser,network,exec)
         - Uses npx/batch wrapper (on Windows prefer direct `node <cli>.js` when wrapping)
[HIGH  ] internal-crm-remote (remote-http · capabilities=unknown)
         - Unknown server package (static scan cannot enumerate runtime tools; run `mcp-gate inspect`)
         - Unencrypted remote http:// MCP endpoint (use https://)
         - Remote MCP endpoint has no static Authorization/API-Key header configured
[LOW   ] custom-ops-helper (stdio · capabilities=unknown)
         - Unknown server package (static scan cannot enumerate runtime tools; run `mcp-gate inspect`)
```

> **Live Generated Audit Dashboard (GitHub Pages):** https://ancz1.github.io/mcp-gate/

![mcp-gate Call-Time Security & Audit Dashboard](docs/screenshot-audit.png)

## Why `mcp-gate`?

LLM-layer HTTP proxies only see tool outputs **after** a tool has already executed and secrets have already entered the client process. Operating at the **MCP stdio boundary** enables two controls HTTP proxies cannot provide:

1. **Call-Time Parameter Firewall (`wrap`)**: Blocks tool calls targeting sensitive files (`~/.ssh`, `.env`, `~/.aws/credentials`), workspace escapes (`../` or cross-drive Windows paths), or destructive shell patterns (`rm -rf`, `curl | sh`, `chmod 777`) **before** the upstream MCP server executes them, returning a spec-compliant `isError: true` response without breaking the stdio stream.
2. **Boundary Secret Redaction**: Scrubs known credential patterns across `result.content[].text`, `result.structuredContent` (in-place string redaction preserving JSON types), `error.message`/`error.data` (excluding `-32022`), and `upstream.stderr` using per-session salted HMAC-SHA256 placeholders (`[REDACTED:<KIND>:<6hex>]`).
3. **Strictly Reversible `--compress` (`v0.1.1`)**: Optional lossless compaction for `tools/call` text outputs (homogeneous JSON columnar folding `_format: "mcp-gate-columnar-v1"` + adjacent identical log line folding `[... N identical lines ...]`). Always runs **after** secret redaction, drops zero rows, preserves key order and exact value types (`decode_text(encode_text(x)[0]) == x`), and simulates potential byte/token savings read-only during `inspect`.
4. **Zero-Execution Config Scan (`audit-config`) & Read-Only Observer (`inspect`)**: Audit client MCP configs without launching a single server, or run `mcp-gate inspect` with **100% byte-for-byte zero mutation** before enforcing policies.

## Install

Requires Python 3.11+ (zero external runtime dependencies):

```bash
pipx install git+https://github.com/Ancz1/mcp-gate.git
# or
uv tool install git+https://github.com/Ancz1/mcp-gate.git
```

For local development:

```bash
git clone https://github.com/Ancz1/mcp-gate.git
cd mcp-gate
pip install -e .
```

## Quickstart & Client Snippets

### 1. Static Config Audit (Zero Processes Launched)

```bash
mcp-gate audit-config --claude ~/.claude.json --cursor ~/.cursor/mcp.json
# Or scan a specific file:
mcp-gate audit-config --file examples/sample_mcp_config.json --html-out audit.html
```

### 2. Read-Only Session Inspection (`inspect` — Zero Byte Mutation)

```bash
mcp-gate inspect --report session.jsonl --html-out report.html -- node /path/to/mcp-server.js
```

### 3. Enforce Call-Time Firewall & Outbound Redaction (`wrap`)

**Grok Build / Claude Code / Cursor (`mcp.json`):**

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

> **Windows Note:** `npx` resolves to `npx.cmd` on Windows. By default, `mcp-gate` rejects `.cmd`/`.bat` batch wrappers to prevent `cmd.exe` metacharacter injection — invoke the runtime entrypoint directly (`-- node C:\path\to\cli.js`), or opt in explicitly with `--allow-cmd-wrapper` (rejects `%` and control characters, verified via real `.cmd` round-trip tests in Windows CI).

### 4. Reconstruct Compressed Payloads Byte-for-Byte (`decode`)

```bash
mcp-gate decode --file compressed.txt --out restored.txt
# or via stdin:
cat compressed.txt | mcp-gate decode
```

## Protocol Compatibility (`2024-11-05` → `2026-07-28`)

| MCP Capability | Spec Revision | `mcp-gate v0.1` Handling |
| --- | --- | --- |
| Stateless `server/discover` & `_meta` version | `2026-07-28` | Era state machine (`UNKNOWN` → `MODERN`/`LEGACY`); never modifies `server/discover` or `initialize`. |
| `-32022 UnsupportedProtocolVersionError` | `2026-07-28` | Passed through byte-for-byte untouched (including `error.data.supported`). |
| `resultType`, `ttlMs`, `cacheScope`, `icons` | `2026-07-28` | Preserved via in-place patching; synthetic blocked replies add `resultType: "complete"` only in `MODERN` era and never attach `ttlMs`/`cacheScope`. |
| `InputRequiredResult` (MRTR) | `2026-07-28` | Passed through completely untouched; `inputResponses` and `requestState` excluded from scanning. |
| `structuredContent` / `outputSchema` | `2025-06-18` | Redacts string leaves in-place without changing JSON types, keys, or array lengths. |
| `tools/list` cursor pagination | `2024-11-05` | Passes through `nextCursor` untouched; treats empty string `""` as a valid cursor (`is not None`). |
| JSON-RPC batch (top-level array) | `2025-03-26` (removed `2025-06-18`) | `inspect`: warn & pass through. `wrap`: rejects with `-32600` by default; `--batch=unpack` evaluates every item individually. |
| Non-JSON upstream `stdout` banners | Real-world quirk | Redirected to `stderr` with `[mcp-gate:warn]` by default (`--passthrough-non-json` to override). |

## Architecture & Concurrency

`mcp-gate` uses a **5-thread + 2 bounded-queue** stdio architecture so slow consumers, blocked guard responses, or noisy `upstream.stderr` can never deadlock or interleave JSON-RPC frames:

```mermaid
flowchart LR
    Client["MCP Client (stdin / stdout)"]
    T1["T1: Client Reader (bounded 32MB line)"]
    Q1["Q_to_server (64 msgs / 64MB)"]
    T2["T2: Upstream Writer (sole stdin writer)"]
    T3["T3: Upstream Reader (bounded 32MB line)"]
    Q2["Q_to_client (64 msgs / 64MB)"]
    T4["T4: Client Writer (sole stdout writer)"]
    T5["T5: Stderr Drain + Redactor"]
    Server["Upstream MCP Server"]

    Client --> T1
    T1 -- "Allowed" --> Q1 --> T2 --> Server
    T1 -. "Guard Blocked (isError:true)" .-> Q2
    Server -- "stdout" --> T3 --> Q2 --> T4 --> Client
    Server -- "stderr" --> T5
```

## Measured Performance (Python 3.11, Windows x64)

| Workload | Measured | Target Budget |
| --- | ---: | ---: |
| 1 KB message redaction (avg over 500 runs) | **0.010 ms** | ≤ 1 ms |
| 5 MB `tools/call` text with active redaction | **24.7 ms** | ≤ 50 ms |
| 5 MB non-JSON stdout fast prefix rejection | **0.020 ms** | ≤ 10 ms |

## Honest Scope & Limitations

- **Guardrail, not an OS sandbox**: Shell pattern rules block common destructive patterns (`rm -rf`, `curl | sh`, `chmod 777`), but string-based blacklists can be bypassed via shell variable indirection or encoding. Use OS containers/VMs for untrusted code execution.
- **Known-pattern redaction**: Built-in regexes cover 12 common credential formats (`xai-`, OpenAI, Anthropic, GitHub PATs, AWS keys, Slack, Stripe, JWT, PEM private keys, DB URIs with passwords, Google API keys) plus custom policy patterns. No regex engine guarantees 100% recall on arbitrary custom secrets.
- **`inspect` is read-only / zero-mutation**, not zero-overhead: it guarantees zero byte changes to JSON-RPC messages while inserting a lightweight local wrapper process.
- **Audit file permissions**: Created atomically with `0600` on POSIX (`os.open`). On Windows NTFS, `chmod` does not enforce POSIX `0600`; file confidentiality relies on user-profile directory ACLs. Audit reports strictly exclude raw payload snippets.

## Roadmap

- **`v0.1.0`**: 2024-11-05 → 2026-07-28 stdio proxy, `audit-config`, read-only `inspect`, call-time firewall, dual-channel HMAC redaction, 5-thread bounded transport.
- **`v0.1.1`**: Strictly reversible/lossless `--compress` (JSON columnar encoding + adjacent identical line folding, zero dropped rows, byte-exact round-trip tests) + [`skills/mcp-gate/SKILL.md`](skills/mcp-gate/SKILL.md).
- **`v0.1.2` (Current)**: Added `mcp-gate decode` CLI entrypoint (`--file` / `stdin` / `--out`) for direct byte-exact reconstruction of `--compress` payloads.
- **`v0.2`**: Session- & `cacheScope`/`ttlMs`-isolated CCR (redacted copy cache + pagination-safe virtual `retrieve` tool), constraint-preserving `tools/list` compaction, and Streamable HTTP transport.

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Includes [`AGENTS.md`](AGENTS.md) with explicit engineering invariants for Grok Build and other coding agents.

## License

MIT — see [LICENSE](LICENSE).
