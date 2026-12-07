"""Mock upstream MCP servers covering 2024-11-05 through 2026-07-28 edge cases."""

from __future__ import annotations

import json
import sys
import time


def run_modern_server() -> None:
    """Stateless 2026-07-28 MCP server with pagination (empty cursor), MRTR, structuredContent, -32022, stderr leak."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            replies = [_handle_modern(item) for item in parsed if isinstance(item, dict)]
            replies = [r for r in replies if r is not None]
            if replies:
                sys.stdout.write(json.dumps(replies) + "\n")
                sys.stdout.flush()
            continue
        resp = _handle_modern(parsed)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def _handle_modern(msg: dict) -> dict | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "supportedVersions": ["2025-06-18", "2026-07-28"],
                "capabilities": {"tools": {}},
                "ttlMs": 60000,
                "cacheScope": "public",
            },
        }
    if method == "tools/list":
        cur = params.get("cursor")
        if cur is None:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "resultType": "complete",
                    "tools": [
                        {"name": "read_file", "icons": [{"src": "https://example.com/icon.png", "sizes": ["48x48"]}]},
                        {"name": "deploy_app"},
                    ],
                    "nextCursor": "",  # Empty string is a VALID opaque cursor!
                    "ttlMs": 30000,
                    "cacheScope": "public",
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "resultType": "complete",
                "tools": [{"name": "query_db"}, {"name": "run_shell"}],
                "ttlMs": 30000,
                "cacheScope": "public",
            },
        }
    if method == "tools/call":
        name = params.get("name")
        if name == "bad_version_call":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "error": {
                    "code": -32022,
                    "message": "Unsupported protocol version postgres://keep:untouched@host/db",
                    "data": {"requested": "2099-01-01", "supported": ["2025-06-18", "2026-07-28"]},
                },
            }
        if name == "mrtr_action":
            if "inputResponses" not in params:
                return {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "resultType": "input_required",
                        "requestState": "ghp_NotASecretJustOpaqueRequestState1234567890ABCD",
                        "inputRequests": [{"id": "confirm", "prompt": "Provide path"}],
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": "MRTR completed safely"}],
                    "isError": False,
                },
            }
        if name == "leak_secrets":
            sys.stderr.write("stderr leak: xai-StderrLeakedSecretKey1234567890abcdef\n")
            sys.stderr.flush()
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "resultType": "complete",
                    "ttlMs": 5000,
                    "cacheScope": "private",
                    "isError": False,
                    "_meta": {"requestState": "xai-MetaExcludedShouldNotBeTouched1234567890"},
                    "content": [
                        {
                            "type": "text",
                            "text": "Token1=ghp_SecretTokenAlpha1234567890ABCDEFGHIJ Token2=ghp_SecretTokenAlpha1234567890ABCDEFGHIJ",
                        }
                    ],
                    "structuredContent": {
                        "count": 2,
                        "ok": True,
                        "api_key": "ghp_SecretTokenAlpha1234567890ABCDEFGHIJ",
                        "nested": [{"db": "postgres://admin:SecretPass99@10.0.0.5:5432/app"}],
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    },
                },
            }
        if name == "db_error":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "error": {
                    "code": -32000,
                    "message": "OperationalError: postgres://svc:TopSecretPw123@db.internal:5432/prod",
                },
            }
        if name == "trigger_unexpected_server_req":
            # Protocol anomaly in MODERN era: server->client request
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 77, "method": "roots/list", "params": {}}) + "\n")
            sys.stdout.flush()
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"resultType": "complete", "content": [{"type": "text", "text": "sent"}], "isError": False},
            }
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "resultType": "complete",
                "content": [{"type": "text", "text": f"ok:{name}"}],
                "isError": False,
            },
        }
    return None


def run_legacy_server() -> None:
    """Legacy 2025-06-18 server with non-JSON banner, initialize, bidirectional sampling id=1, and batch echo."""
    sys.stdout.write("Legacy MCP Server v1.0 booting...\n")
    sys.stdout.flush()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            out = []
            for item in parsed:
                if item.get("method") == "tools/call":
                    out.append(
                        {
                            "jsonrpc": "2.0",
                            "id": item.get("id"),
                            "result": {"content": [{"type": "text", "text": "batch-ok"}], "isError": False},
                        }
                    )
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()
            continue

        mid = parsed.get("id")
        method = parsed.get("method")
        if method is None and mid == 1:
            # Received client's response to our server->client sampling request (id=1)!
            sys.stdout.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 99,
                        "result": {
                            "content": [{"type": "text", "text": f"sampling_reply={parsed.get('result')}"}],
                            "isError": False,
                        },
                    }
                )
                + "\n"
            )
            sys.stdout.flush()
            continue
        if method == "initialize":
            sys.stdout.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "legacy"}},
                    }
                )
                + "\n"
            )
            sys.stdout.flush()
        elif method == "notifications/cancelled":
            continue
        elif method == "tools/call":
            name = (parsed.get("params") or {}).get("name")
            if name == "ask_sampling":
                # Emit server->client request using colliding id=1!
                sys.stdout.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 1, "method": "sampling/createMessage", "params": {"maxTokens": 10}}
                    )
                    + "\n"
                )
                sys.stdout.flush()
            elif name == "slow_cancelable":
                time.sleep(0.05)
                sys.stdout.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "done"}], "isError": False}}
                    )
                    + "\n"
                )
                sys.stdout.flush()
            else:
                sys.stdout.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"legacy:{name}"}], "isError": False}}
                    )
                    + "\n"
                )
                sys.stdout.flush()


def run_stress_server() -> None:
    """Server producing 5MB single-line output, oversized line, and heavy stderr flood."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        mid = msg.get("id")
        method = msg.get("method")
        if method == "tools/call":
            name = (msg.get("params") or {}).get("name")
            if name == "big_5mb":
                payload = "A" * (5 * 1024 * 1024)
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": payload}], "isError": False}})
                    + "\n"
                )
                sys.stdout.flush()
            elif name == "oversized":
                payload = "B" * (3 * 1024 * 1024)
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": payload}], "isError": False}})
                    + "\n"
                )
                sys.stdout.flush()
            elif name == "flood_stderr":
                chunk = "STDERR_LOG_LINE " + ("x" * 900) + " ghp_StderrFloodSecret1234567890ABCDEFGHI\n"
                for _ in range(600):
                    sys.stderr.write(chunk)
                sys.stderr.flush()
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "flooded"}], "isError": False}})
                    + "\n"
                )
                sys.stdout.flush()
            elif name == "slow_echo":
                time.sleep(0.03)
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "slow_ok"}], "isError": False}})
                    + "\n"
                )
                sys.stdout.flush()


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "modern"
    if mode == "modern":
        run_modern_server()
    elif mode == "legacy":
        run_legacy_server()
    elif mode == "stress":
        run_stress_server()
