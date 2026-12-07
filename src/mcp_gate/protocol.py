"""MCP protocol state machine (2024-11-05 through 2026-07-28) and message helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import threading
from typing import Any

MODERN_PROTOCOL_DATE = "2026-07-28"
META_PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
UNSUPPORTED_PROTOCOL_VERSION_CODE = -32022

# Protocol-level keys that MUST NEVER be scanned or mutated by guard or redactor.
EXCLUDED_SCAN_KEYS: frozenset[str] = frozenset(
    {
        "_meta",
        "requestState",
        "inputRequests",
        "inputResponses",
        "cursor",
        "progressToken",
        "sessionId",
        "taskId",
    }
)


class ProtocolEra(str, Enum):
    UNKNOWN = "UNKNOWN"
    LEGACY = "LEGACY"
    MODERN = "MODERN"


def looks_like_json_bytes(raw: bytes) -> bool:
    """Fast O(1) prefix check to skip json.loads on huge non-JSON stdout lines."""
    i = 0
    n = len(raw)
    while i < n and raw[i] in (0x20, 0x09, 0x0D, 0x0A):
        i += 1
    if i >= n:
        return False
    return raw[i] in (0x7B, 0x5B)  # '{' or '['


def is_jsonrpc_request(msg: dict[str, Any]) -> bool:
    return "method" in msg and "id" in msg and msg["id"] is not None


def is_jsonrpc_notification(msg: dict[str, Any]) -> bool:
    return "method" in msg and ("id" not in msg or msg["id"] is None)


def is_jsonrpc_response(msg: dict[str, Any]) -> bool:
    return "id" in msg and "method" not in msg and ("result" in msg or "error" in msg)


def is_unsupported_version_error(msg: dict[str, Any]) -> bool:
    err = msg.get("error")
    return isinstance(err, dict) and err.get("code") == UNSUPPORTED_PROTOCOL_VERSION_CODE


def is_input_required_result(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if result.get("resultType") == "input_required":
        return True
    if "inputRequests" in result or "requestState" in result:
        return True
    return False


def has_next_cursor(result: Any) -> bool:
    """MCP pagination: empty string '' is a valid opaque cursor; check `is not None`."""
    if not isinstance(result, dict):
        return False
    return "nextCursor" in result and result["nextCursor"] is not None


def extract_meta_protocol_version(msg: dict[str, Any]) -> str | None:
    params = msg.get("params")
    if not isinstance(params, dict):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return None
    for key in (META_PROTOCOL_VERSION_KEY, "protocolVersion"):
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def version_is_modern(version: str | None) -> bool:
    if not version:
        return False
    return version >= MODERN_PROTOCOL_DATE


@dataclass
class ProtocolState:
    """Thread-safe connection-scoped era and negotiated protocol version tracker."""

    era: ProtocolEra = ProtocolEra.UNKNOWN
    request_meta_version: str | None = None
    discover_supported_versions: list[str] = field(default_factory=list)
    initialize_response_version: str | None = None
    unknown_era_warned: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def observe_client_message(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        meta_ver = extract_meta_protocol_version(msg)
        with self._lock:
            if meta_ver:
                self.request_meta_version = meta_ver
                if self.era == ProtocolEra.UNKNOWN:
                    self.era = ProtocolEra.MODERN
            if method == "server/discover":
                if self.era == ProtocolEra.UNKNOWN:
                    self.era = ProtocolEra.MODERN
            elif method == "initialize":
                if self.era == ProtocolEra.UNKNOWN:
                    self.era = ProtocolEra.LEGACY

    def observe_server_response(self, method: str | None, msg: dict[str, Any]) -> None:
        result = msg.get("result")
        if not isinstance(result, dict):
            return
        with self._lock:
            if method == "server/discover":
                if self.era == ProtocolEra.UNKNOWN:
                    self.era = ProtocolEra.MODERN
                versions = result.get("supportedVersions")
                if isinstance(versions, list):
                    self.discover_supported_versions = [
                        str(v) for v in versions if isinstance(v, str)
                    ]
            elif method == "initialize":
                if self.era == ProtocolEra.UNKNOWN:
                    self.era = ProtocolEra.LEGACY
                ver = result.get("protocolVersion")
                if isinstance(ver, str) and ver.strip():
                    self.initialize_response_version = ver.strip()
            else:
                if (
                    self.era == ProtocolEra.UNKNOWN
                    and any(k in result for k in ("resultType", "ttlMs", "cacheScope"))
                ):
                    self.era = ProtocolEra.MODERN

    def negotiated_version(self) -> str | None:
        """Version priority:
        1) Request params._meta protocolVersion (modern per-request authoritative)
        2) server/discover supportedVersions (latest supported if no meta version seen yet)
        3) initialize response result.protocolVersion (legacy authoritative)
        4) None (unknown/legacy default)
        """
        with self._lock:
            if self.request_meta_version:
                return self.request_meta_version
            if self.discover_supported_versions:
                return sorted(self.discover_supported_versions)[-1]
            if self.initialize_response_version:
                return self.initialize_response_version
            return None

    def should_include_result_type(self, request_msg: dict[str, Any] | None = None) -> tuple[bool, bool]:
        """Returns (include_result_type, emit_unknown_warning)."""
        req_ver = extract_meta_protocol_version(request_msg) if request_msg else None
        with self._lock:
            if req_ver:
                return version_is_modern(req_ver), False
            if self.era == ProtocolEra.MODERN:
                ver = self.request_meta_version or (
                    sorted(self.discover_supported_versions)[-1]
                    if self.discover_supported_versions
                    else MODERN_PROTOCOL_DATE
                )
                return version_is_modern(ver), False
            if self.era == ProtocolEra.LEGACY:
                return version_is_modern(self.initialize_response_version), False
            warn_now = not self.unknown_era_warned
            self.unknown_era_warned = True
            return False, warn_now


def build_blocked_tool_response(
    request_id: Any,
    *,
    tool_name: str,
    policy_code: str,
    reason_code: str,
    include_result_type: bool,
) -> dict[str, Any]:
    """Build spec-compliant CallToolResult with isError=True (never attaches ttlMs/cacheScope)."""
    result: dict[str, Any] = {
        "content": [
            {
                "type": "text",
                "text": (
                    f"[mcp-gate:blocked] policy={policy_code} "
                    f"tool={tool_name} reason={reason_code}"
                ),
            }
        ],
        "isError": True,
    }
    if include_result_type:
        result["resultType"] = "complete"
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def build_batch_rejected_response() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": -32600,
            "message": "[mcp-gate] JSON-RPC batching is not supported; send requests individually",
        },
    }
