"""Five-thread deadlock-free stdio MCP proxy (`inspect` read-only and `wrap` security gateway)."""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO, Literal, Sequence

from .audit import AuditRecorder
from .compress import compress_outbound_message
from .guard import CallTimeGuard, PolicyConfig
from .protocol import (
    ProtocolEra,
    ProtocolState,
    build_batch_rejected_response,
    build_blocked_tool_response,
    has_next_cursor,
    is_jsonrpc_notification,
    is_jsonrpc_request,
    is_jsonrpc_response,
    looks_like_json_bytes,
)
from .redact import SecretRedactor
from .transport import (
    BoundedLineReader,
    BoundedMessageQueue,
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_QUEUE_MAX_BYTES,
    DEFAULT_QUEUE_MAX_ITEMS,
    resolve_upstream_command,
    spawn_upstream_process,
)

ProxyMode = Literal["inspect", "wrap"]
BatchPolicy = Literal["reject", "unpack"]


@dataclass(slots=True)
class PendingRequest:
    method: str
    tool_name: str | None
    started_at: float


class McpGateProxy:
    """Transparent stdio MCP proxy with single-writer queues, dual pending tables, and T5 stderr drain."""

    def __init__(
        self,
        *,
        mode: ProxyMode,
        command: Sequence[str],
        policy: PolicyConfig | None = None,
        workspace_root: str | Path | None = None,
        batch_policy: BatchPolicy = "reject",
        compress: bool = False,
        allow_cmd_wrapper: bool = False,
        passthrough_non_json: bool = False,
        inherit_stderr: bool = False,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        queue_max_items: int = DEFAULT_QUEUE_MAX_ITEMS,
        queue_max_bytes: int = DEFAULT_QUEUE_MAX_BYTES,
        report_path: str | Path | None = None,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
        diag_err: Any | None = None,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.mode = mode
        self.command = list(command)
        self.policy = policy or PolicyConfig()
        self.workspace_root = workspace_root
        self.batch_policy = batch_policy
        self.compress = compress
        self.allow_cmd_wrapper = allow_cmd_wrapper
        self.passthrough_non_json = passthrough_non_json
        self.inherit_stderr = inherit_stderr
        self.max_line_bytes = max_line_bytes

        self.client_in = client_in if client_in is not None else sys.stdin.buffer
        self.client_out = client_out if client_out is not None else sys.stdout.buffer
        self.diag_err = diag_err if diag_err is not None else sys.stderr
        self.cwd = cwd
        self.env = env

        self.protocol = ProtocolState()
        self.guard = CallTimeGuard(self.policy, workspace_root=workspace_root)
        self.redactor = SecretRedactor(custom_patterns=self.policy.custom_redaction_patterns)
        self.audit = AuditRecorder(mode=mode, report_path=report_path)

        # Dual independent pending maps to prevent Client<->Server ID namespace collisions.
        self._pending_lock = threading.Lock()
        self._client_pending: dict[Any, PendingRequest] = {}
        self._server_pending: dict[Any, PendingRequest] = {}

        self._q_to_server = BoundedMessageQueue(
            max_items=queue_max_items,
            max_bytes=queue_max_bytes,
            on_slow=lambda dt: self._warn_slow("client->server", dt),
        )
        self._q_to_client = BoundedMessageQueue(
            max_items=queue_max_items,
            max_bytes=queue_max_bytes,
            on_slow=lambda dt: self._warn_slow("server->client", dt),
        )
        self._diag_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None

    def _log_err(self, line: str) -> None:
        with self._diag_lock:
            try:
                self.diag_err.write(line if line.endswith("\n") else line + "\n")
                self.diag_err.flush()
            except Exception:  # noqa: BLE001
                pass

    def _warn_slow(self, direction: str, elapsed_s: float) -> None:
        self.audit.note_slow_consumer(direction, elapsed_s * 1000.0)
        self._log_err(f"[mcp-gate:warn slow-consumer] direction={direction} wait_ms={elapsed_s*1000:.0f}")

    def _serialize_json_line(self, obj: Any) -> bytes:
        return (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

    # ------------------------------------------------------------------
    # Message routing (pure logic, also directly unit-testable)
    # ------------------------------------------------------------------

    def _handle_single_client_obj(
        self,
        msg: dict[str, Any],
        *,
        raw_line: bytes | None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
        """Process one Client->Server JSON-RPC object.

        Returns (forward_obj_or_None, synthetic_client_reply_or_None, forward_unchanged_raw).
        """
        self.protocol.observe_client_message(msg)
        self.audit.set_protocol_info(self.protocol.era.value, self.protocol.negotiated_version())

        # Case 1: Client response to a legacy Server->Client request
        if is_jsonrpc_response(msg):
            req_id = msg.get("id")
            with self._pending_lock:
                self._server_pending.pop(req_id, None)
            return msg, None, True

        # Case 2: Notification (including notifications/cancelled)
        if is_jsonrpc_notification(msg):
            if msg.get("method") == "notifications/cancelled":
                params = msg.get("params")
                if isinstance(params, dict) and "requestId" in params:
                    with self._pending_lock:
                        self._client_pending.pop(params["requestId"], None)
            return msg, None, True

        # Case 3: Client->Server request
        if is_jsonrpc_request(msg):
            method = str(msg["method"])
            req_id = msg["id"]
            params = msg.get("params")
            tool_name = (
                str(params.get("name"))
                if method == "tools/call" and isinstance(params, dict) and params.get("name")
                else None
            )

            # Never alter server/discover or initialize
            if method in ("server/discover", "initialize"):
                with self._pending_lock:
                    self._client_pending[req_id] = PendingRequest(method, None, time.monotonic())
                return msg, None, True

            if method == "tools/call" and tool_name:
                self.audit.note_tool_call(tool_name)
                decision = self.guard.evaluate_tool_call(params)
                if not decision.allowed:
                    if self.mode == "wrap":
                        self.audit.note_blocked(
                            tool_name, decision.policy_code, decision.reason_code, decision.param_name
                        )
                        include_rt, warn_unknown = self.protocol.should_include_result_type(msg)
                        if warn_unknown:
                            self._log_err(
                                "[mcp-gate:warn] synthesizing blocked response in UNKNOWN protocol era; "
                                "using legacy CallToolResult shape"
                            )
                        reply = build_blocked_tool_response(
                            req_id,
                            tool_name=tool_name,
                            policy_code=decision.policy_code,
                            reason_code=decision.reason_code,
                            include_result_type=include_rt,
                        )
                        return None, reply, False
                    # inspect mode: record what would have been blocked, forward raw untouched
                    self.audit.record_event(
                        "guard_would_block",
                        tool=tool_name,
                        policy=decision.policy_code,
                        reason=decision.reason_code,
                        param=decision.param_name or None,
                    )

            with self._pending_lock:
                self._client_pending[req_id] = PendingRequest(method, tool_name, time.monotonic())
            return msg, None, True

        return msg, None, True

    def _handle_client_line(self, raw_line: bytes) -> None:
        self.audit.note_client_message(len(raw_line))
        if not looks_like_json_bytes(raw_line):
            self._q_to_server.put(raw_line)
            return
        try:
            parsed = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._q_to_server.put(raw_line)
            return

        # JSON-RPC batch (top-level list)
        if isinstance(parsed, list):
            if self.mode == "inspect":
                self.audit.note_batch("inspect_passthrough", len(raw_line))
                self._log_err("[mcp-gate:warn] JSON-RPC batch observed in inspect mode; passing through")
                self._q_to_server.put(raw_line)
                return
            if self.batch_policy == "reject":
                self.audit.note_batch("wrap_rejected", len(raw_line))
                self._q_to_client.put(self._serialize_json_line(build_batch_rejected_response()))
                return
            # --batch=unpack: evaluate every item through the exact same guard pipeline
            self.audit.note_batch("wrap_unpacked", len(raw_line))
            forwarded_items: list[Any] = []
            blocked_replies: list[Any] = []
            for item in parsed:
                if isinstance(item, dict):
                    fwd, reply, _ = self._handle_single_client_obj(item, raw_line=None)
                    if fwd is not None:
                        forwarded_items.append(fwd)
                    if reply is not None:
                        blocked_replies.append(reply)
                else:
                    forwarded_items.append(item)
            if blocked_replies:
                payload = blocked_replies if len(blocked_replies) > 1 else blocked_replies[0]
                self._q_to_client.put(self._serialize_json_line(payload))
            if forwarded_items:
                self._q_to_server.put(self._serialize_json_line(forwarded_items))
            return

        if not isinstance(parsed, dict):
            self._q_to_server.put(raw_line)
            return

        fwd, reply, keep_raw = self._handle_single_client_obj(parsed, raw_line=raw_line)
        if reply is not None:
            self._q_to_client.put(self._serialize_json_line(reply))
        if fwd is not None:
            self._q_to_server.put(raw_line if keep_raw else self._serialize_json_line(fwd))

    def _handle_single_server_obj(
        self,
        msg: dict[str, Any],
        *,
        raw_bytes_len: int,
    ) -> tuple[dict[str, Any], bool]:
        """Process one Server->Client JSON-RPC object. Returns (msg, was_mutated)."""
        # Case 1: Server->Client notification
        if is_jsonrpc_notification(msg):
            if msg.get("method") == "notifications/cancelled":
                params = msg.get("params")
                if isinstance(params, dict) and "requestId" in params:
                    with self._pending_lock:
                        self._server_pending.pop(params["requestId"], None)
            return msg, False

        # Case 2: Server->Client request (legacy sampling/roots/elicitation)
        if is_jsonrpc_request(msg):
            method = str(msg["method"])
            req_id = msg["id"]
            if self.protocol.era == ProtocolEra.MODERN:
                self._log_err(
                    f"[mcp-gate:warn] unexpected server->client request '{method}' in MODERN era; passing through"
                )
                self.audit.record_event("unexpected_server_request", method=method, era="MODERN")
                return msg, False
            with self._pending_lock:
                self._server_pending[req_id] = PendingRequest(method, None, time.monotonic())
            return msg, False

        # Case 3: Server->Client response to a client request
        if is_jsonrpc_response(msg):
            req_id = msg.get("id")
            with self._pending_lock:
                pending = self._client_pending.pop(req_id, None)
            method = pending.method if pending else None
            tool_name = pending.tool_name if pending else None

            self.protocol.observe_server_response(method, msg)
            self.audit.set_protocol_info(self.protocol.era.value, self.protocol.negotiated_version())

            # Never alter server/discover or initialize responses
            if method in ("server/discover", "initialize"):
                return msg, False

            # Track tools/list pagination cleanly ("" is a valid cursor!)
            if method == "tools/list":
                result = msg.get("result")
                if isinstance(result, dict):
                    tools = result.get("tools")
                    t_count = len(tools) if isinstance(tools, list) else 0
                    self.audit.note_tools_list_page(t_count, raw_bytes_len, has_next_cursor(result))
                return msg, False

            if method == "tools/call":
                self.audit.note_tool_response_bytes(raw_bytes_len)

            # Outbound secret scan (inspect) or in-place redaction (wrap)
            mutate = self.mode == "wrap"
            mutated, findings = self.redactor.process_outbound_message(msg, mutate=mutate)
            for f in findings:
                self.audit.note_redaction(
                    kind=f.kind,
                    hmac_id=f.hmac_id,
                    matched_length=f.matched_length,
                    line_no=f.line_no,
                    channel=f.channel,
                    tool=tool_name,
                )

            if method == "tools/call":
                if self.mode == "wrap" and self.compress:
                    c_mutated, b_before, b_after = compress_outbound_message(msg, mutate=True)
                    if b_before > 0:
                        self.audit.note_compression(
                            before_bytes=b_before,
                            after_bytes=b_after,
                            applied=True,
                            tool=tool_name,
                        )
                    mutated = mutated or c_mutated
                elif self.mode == "inspect":
                    _, b_before, b_after = compress_outbound_message(msg, mutate=False)
                    if b_before > 0:
                        self.audit.note_compression(
                            before_bytes=b_before,
                            after_bytes=b_after,
                            applied=False,
                            tool=tool_name,
                        )
            return msg, mutated

        return msg, False

    def _handle_server_line(self, raw_line: bytes) -> None:
        self.audit.note_server_message(len(raw_line))
        if not looks_like_json_bytes(raw_line):
            self.audit.note_non_json_stdout(len(raw_line))
            if self.passthrough_non_json:
                self._q_to_client.put(raw_line)
            else:
                preview = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                self._log_err(f"[mcp-gate:warn non-json-stdout] {preview[:200]}")
            return

        try:
            parsed = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.audit.note_non_json_stdout(len(raw_line))
            if self.passthrough_non_json:
                self._q_to_client.put(raw_line)
            else:
                self._log_err(
                    f"[mcp-gate:warn invalid-json-stdout] redirected {len(raw_line)} bytes to stderr"
                )
            return

        if isinstance(parsed, list):
            if self.mode == "inspect":
                self._q_to_client.put(raw_line)
                return
            any_mutated = False
            for idx, item in enumerate(parsed):
                if isinstance(item, dict):
                    new_item, mutated = self._handle_single_server_obj(item, raw_bytes_len=len(raw_line))
                    if mutated:
                        parsed[idx] = new_item
                        any_mutated = True
            self._q_to_client.put(
                self._serialize_json_line(parsed) if any_mutated else raw_line
            )
            return

        if not isinstance(parsed, dict):
            self._q_to_client.put(raw_line)
            return

        new_msg, mutated = self._handle_single_server_obj(parsed, raw_bytes_len=len(raw_line))
        # INVARIANT: In inspect mode or untouched wrap traffic, forward exact original bytes!
        self._q_to_client.put(
            self._serialize_json_line(new_msg) if mutated else raw_line
        )

    # ------------------------------------------------------------------
    # Five I/O threads + graceful shutdown orchestration
    # ------------------------------------------------------------------

    def _t1_read_client(self) -> None:
        reader = BoundedLineReader(self.client_in, max_bytes=self.max_line_bytes)
        try:
            while not self._stop_event.is_set():
                line, discarded = reader.readline()
                if discarded:
                    self.audit.note_oversized_line("client->server", discarded)
                    self._log_err(
                        f"[mcp-gate:error line-too-large] direction=client->server discarded={discarded}"
                    )
                    continue
                if line is None:
                    break
                if not line.strip():
                    continue
                self._handle_client_line(line)
        except Exception as exc:  # noqa: BLE001
            self._log_err(f"[mcp-gate:error client-reader] {exc}")
        finally:
            self._q_to_server.put(None)

    def _t2_write_server(self, upstream_stdin: BinaryIO) -> None:
        try:
            while True:
                got, payload = self._q_to_server.get(timeout=0.1)
                if not got:
                    if self._stop_event.is_set():
                        break
                    continue
                if payload is None:
                    break
                upstream_stdin.write(payload)
                upstream_stdin.flush()
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._log_err(f"[mcp-gate:error server-writer] {exc}")
        finally:
            try:
                upstream_stdin.close()
            except Exception:  # noqa: BLE001
                pass

    def _t3_read_server(self, upstream_stdout: BinaryIO) -> None:
        reader = BoundedLineReader(upstream_stdout, max_bytes=self.max_line_bytes)
        try:
            while True:
                line, discarded = reader.readline()
                if discarded:
                    self.audit.note_oversized_line("server->client", discarded)
                    self._log_err(
                        f"[mcp-gate:error line-too-large] direction=server->client discarded={discarded}"
                    )
                    continue
                if line is None:
                    break
                if not line.strip():
                    continue
                self._handle_server_line(line)
        except Exception as exc:  # noqa: BLE001
            self._log_err(f"[mcp-gate:error server-reader] {exc}")

    def _t4_write_client(self) -> None:
        try:
            while True:
                got, payload = self._q_to_client.get(timeout=0.1)
                if not got:
                    if self._stop_event.is_set():
                        break
                    continue
                if payload is None:
                    break
                self.client_out.write(payload)
                self.client_out.flush()
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._log_err(f"[mcp-gate:error client-writer] {exc}")

    def _t5_read_stderr(self, upstream_stderr: BinaryIO) -> None:
        reader = BoundedLineReader(upstream_stderr, max_bytes=min(self.max_line_bytes, 4 * 1024 * 1024))
        try:
            while True:
                line, discarded = reader.readline()
                if discarded:
                    self._log_err(f"[mcp-gate:warn stderr-line-too-large] discarded={discarded}")
                    continue
                if line is None:
                    break
                text = line.decode("utf-8", errors="replace")
                if self.mode == "wrap":
                    redacted, findings = self.redactor.redact_text(text, channel="stderr")
                    for f in findings:
                        self.audit.note_redaction(
                            kind=f.kind,
                            hmac_id=f.hmac_id,
                            matched_length=f.matched_length,
                            line_no=f.line_no,
                            channel="stderr",
                        )
                    self._log_err(redacted)
                else:
                    findings = self.redactor.scan_text(text, channel="stderr")
                    for f in findings:
                        self.audit.note_redaction(
                            kind=f.kind,
                            hmac_id=f.hmac_id,
                            matched_length=f.matched_length,
                            line_no=f.line_no,
                            channel="stderr",
                        )
                    self._log_err(text)
        except Exception:  # noqa: BLE001
            pass

    def _terminate_upstream(self) -> None:
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass

    def run(self, *, install_signal_handlers: bool = False) -> int:
        """Start upstream process and run the 5-thread proxy until EOF or termination."""
        resolved = resolve_upstream_command(
            self.command, allow_cmd_wrapper=self.allow_cmd_wrapper
        )
        proc, stderr_is_piped = spawn_upstream_process(
            resolved,
            cwd=self.cwd,
            env=self.env,
            inherit_stderr=self.inherit_stderr,
        )
        self._proc = proc
        assert proc.stdin is not None and proc.stdout is not None

        prev_handlers: dict[int, Any] = {}
        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            def _on_signal(_signum: int, _frame: Any) -> None:
                self._stop_event.set()
                self._q_to_server.close()

            for sig_name in ("SIGINT", "SIGTERM"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    try:
                        prev_handlers[sig] = signal.getsignal(sig)
                        signal.signal(sig, _on_signal)
                    except (ValueError, OSError):
                        pass

        atexit.register(self._terminate_upstream)

        t1 = threading.Thread(target=self._t1_read_client, name="mcp-gate-t1-client-in", daemon=True)
        t2 = threading.Thread(target=self._t2_write_server, args=(proc.stdin,), name="mcp-gate-t2-server-out", daemon=True)
        t3 = threading.Thread(target=self._t3_read_server, args=(proc.stdout,), name="mcp-gate-t3-server-in", daemon=True)
        t4 = threading.Thread(target=self._t4_write_client, name="mcp-gate-t4-client-out", daemon=True)
        t5 = (
            threading.Thread(target=self._t5_read_stderr, args=(proc.stderr,), name="mcp-gate-t5-stderr", daemon=True)
            if stderr_is_piped and proc.stderr is not None
            else None
        )

        for t in (t1, t2, t3, t4):
            t.start()
        if t5 is not None:
            t5.start()

        try:
            # Wait for client stream and upstream stdout to complete naturally
            t1.join()
            t2.join(timeout=2.0)
            t3.join(timeout=5.0)
            # Graceful drain: ensure last blocked/normal response reaches client before shutdown!
            self._q_to_client.wait_empty(timeout=2.0)
            self._q_to_client.put(None)
            t4.join(timeout=2.0)
        finally:
            self._stop_event.set()
            self._terminate_upstream()
            if t5 is not None:
                t5.join(timeout=1.0)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:  # noqa: BLE001
                        pass
            self._q_to_server.close()
            self._q_to_client.close()
            self.audit.close()
            try:
                atexit.unregister(self._terminate_upstream)
            except Exception:  # noqa: BLE001
                pass
            for sig, handler in prev_handlers.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

        return int(proc.returncode or 0)
