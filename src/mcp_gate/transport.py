"""Cross-platform process transport, Windows .cmd safety, bounded lines, and bounded queues."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import BinaryIO, Callable, Sequence

DEFAULT_MAX_LINE_BYTES = 32 * 1024 * 1024  # 32 MB
DEFAULT_READ_CHUNK_BYTES = 64 * 1024  # 64 KB
DEFAULT_QUEUE_MAX_ITEMS = 64
DEFAULT_QUEUE_MAX_BYTES = 64 * 1024 * 1024  # 64 MB


class CommandResolutionError(ValueError):
    """Raised when an upstream MCP server command cannot be safely launched."""


def _escape_win32_arg_for_cmd(arg: str) -> str:
    """Escape a single argument for `cmd.exe /d /s /c ""exe" "arg" ..."` -> CommandLineToArgvW.

    Rules:
    - Reject control chars (\r, \n, \x00) and '%' (cmd.exe expands %VAR% even inside quotes).
    - Wrap EVERY argument in double quotes so `& | < >` are inert without inserting `^`
      (which cmd.exe treats as a literal character inside double quotes!).
    - Inside double quotes, escape internal quotes and trailing backslashes per CommandLineToArgvW.
    """
    for bad in ("\r", "\n", "\x00", "%"):
        if bad in arg:
            raise CommandResolutionError(
                f"Argument contains disallowed character {bad!r} for Windows .cmd wrapper; "
                "invoke the target runtime directly (e.g. `-- node path\\to\\cli.js`)."
            )
    # Build CommandLineToArgvW-safe quoted token without introducing literal '^'.
    out: list[str] = ['"']
    backslashes = 0
    for ch in arg:
        if ch == "\\":
            backslashes += 1
        elif ch == '"':
            out.append("\\" * (backslashes * 2 + 1))
            out.append('"')
            backslashes = 0
        else:
            if backslashes:
                out.append("\\" * backslashes)
                backslashes = 0
            out.append(ch)
    if backslashes:
        out.append("\\" * (backslashes * 2))
    out.append('"')
    return "".join(out)


def build_cmd_wrapper_cmdline(resolved_cmd_path: str, args: Sequence[str]) -> str:
    """Build a single raw command-line string for CreateProcessW (`shell=False`).

    Passing a raw `str` to subprocess.Popen(..., shell=False) on Windows bypasses Python's
    subprocess.list2cmdline double-escaping so `cmd.exe /d /s /c ""script.cmd" "arg1""`
    parses identically to the documented cmd.exe /s quote-stripping rules.
    """
    comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"
    quoted_parts = [_escape_win32_arg_for_cmd(resolved_cmd_path)]
    quoted_parts.extend(_escape_win32_arg_for_cmd(a) for a in args)
    inner = " ".join(quoted_parts)
    return f'"{comspec}" /d /s /c "{inner}"'


@dataclass(slots=True)
class ResolvedCommand:
    popen_args: list[str] | str
    display_executable: str
    used_cmd_wrapper: bool


def resolve_upstream_command(
    command: Sequence[str],
    *,
    allow_cmd_wrapper: bool = False,
    platform: str | None = None,
) -> ResolvedCommand:
    """Resolve an upstream command safely across POSIX and Windows."""
    if not command:
        raise CommandResolutionError("No upstream MCP server command provided after `--`.")

    plat = platform or sys.platform
    raw_exe = command[0]
    rest = list(command[1:])

    if os.path.sep in raw_exe or (os.path.altsep and os.path.altsep in raw_exe):
        candidate = Path(raw_exe)
        resolved = str(candidate) if candidate.exists() else shutil.which(raw_exe)
    else:
        resolved = shutil.which(raw_exe)

    if not resolved:
        raise CommandResolutionError(
            f"Upstream executable '{raw_exe}' not found in PATH. "
            "Provide an absolute executable path (e.g. `-- python server.py` or `-- node path/to/cli.js`)."
        )

    ext = Path(resolved).suffix.lower()
    if plat == "win32" and ext in (".cmd", ".bat"):
        if not allow_cmd_wrapper:
            raise CommandResolutionError(
                f"Resolved '{raw_exe}' to Windows batch wrapper '{resolved}'. "
                "Batch wrappers are disabled by default to prevent cmd.exe metacharacter issues. "
                "Prefer invoking the entrypoint directly (e.g. `-- node C:\\path\\to\\cli.js`), "
                "or pass `--allow-cmd-wrapper` to opt in."
            )
        cmdline = build_cmd_wrapper_cmdline(resolved, rest)
        return ResolvedCommand(
            popen_args=cmdline,
            display_executable=resolved,
            used_cmd_wrapper=True,
        )

    return ResolvedCommand(
        popen_args=[resolved, *rest],
        display_executable=resolved,
        used_cmd_wrapper=False,
    )


def spawn_upstream_process(
    resolved: ResolvedCommand,
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    inherit_stderr: bool = False,
) -> tuple[subprocess.Popen[bytes], bool]:
    """Launch upstream server with binary pipes. Returns (proc, stderr_is_piped)."""
    stderr_target: int | BinaryIO = subprocess.PIPE
    stderr_is_piped = True

    if inherit_stderr:
        try:
            sys.stderr.fileno()
            stderr_target = sys.stderr  # type: ignore[assignment]
            stderr_is_piped = False
        except Exception:  # noqa: BLE001
            # Environments like pytest capsys or GUI hosts have no real fileno(); fall back safely.
            stderr_target = subprocess.PIPE
            stderr_is_piped = True

    proc = subprocess.Popen(
        resolved.popen_args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr_target,
        cwd=str(cwd) if cwd else None,
        env=env,
        shell=False,
        bufsize=0,
    )
    return proc, stderr_is_piped


class BoundedLineReader:
    """Chunked line reader enforcing a strict max line length without truncating JSON."""

    def __init__(
        self,
        stream: BinaryIO,
        *,
        max_bytes: int = DEFAULT_MAX_LINE_BYTES,
        chunk_size: int = DEFAULT_READ_CHUNK_BYTES,
    ) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._chunk_size = chunk_size
        self._buf = bytearray()
        self._eof = False

    def _read_chunk(self) -> bytes:
        read1 = getattr(self._stream, "read1", None)
        if callable(read1):
            return read1(self._chunk_size)
        return self._stream.read(self._chunk_size)

    def readline(self) -> tuple[bytes | None, int]:
        """Returns (line_bytes, oversized_discarded_bytes).

        - Normal line: (b"...\\n", 0)
        - EOF with no data: (None, 0)
        - Line exceeding max_bytes: (b"", total_discarded_bytes) — full line drained & dropped!
        """
        while True:
            nl_idx = self._buf.find(b"\n")
            if nl_idx != -1:
                line = bytes(self._buf[: nl_idx + 1])
                del self._buf[: nl_idx + 1]
                if len(line) > self._max_bytes:
                    return b"", len(line)
                return line, 0

            if len(self._buf) > self._max_bytes:
                # Oversized line without newline yet: drain until next newline or EOF.
                discarded = len(self._buf)
                self._buf.clear()
                while True:
                    chunk = self._read_chunk()
                    if not chunk:
                        self._eof = True
                        return b"", discarded
                    pos = chunk.find(b"\n")
                    if pos != -1:
                        discarded += pos + 1
                        self._buf.extend(chunk[pos + 1 :])
                        return b"", discarded
                    discarded += len(chunk)

            if self._eof:
                if not self._buf:
                    return None, 0
                line = bytes(self._buf)
                self._buf.clear()
                if len(line) > self._max_bytes:
                    return b"", len(line)
                return line, 0

            chunk = self._read_chunk()
            if not chunk:
                self._eof = True
            else:
                self._buf.extend(chunk)


class BoundedMessageQueue:
    """Thread-safe queue bounded by both item count and total payload bytes."""

    def __init__(
        self,
        *,
        max_items: int = DEFAULT_QUEUE_MAX_ITEMS,
        max_bytes: int = DEFAULT_QUEUE_MAX_BYTES,
        slow_warn_s: float = 0.2,
        on_slow: Callable[[float], None] | None = None,
    ) -> None:
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._slow_warn_s = slow_warn_s
        self._on_slow = on_slow
        self._items: deque[bytes | None] = deque()
        self._current_bytes = 0
        self._closed = False
        self._cond = threading.Condition()

    def put(self, item: bytes | None) -> bool:
        """Enqueue bytes (or None sentinel). Blocks when full; returns False if closed."""
        size = len(item) if item is not None else 0
        t0 = time.monotonic()
        warned = False
        with self._cond:
            while (
                item is not None
                and not self._closed
                and len(self._items) > 0
                and (
                    len(self._items) >= self._max_items
                    or self._current_bytes + size > self._max_bytes
                )
            ):
                remaining = self._slow_warn_s - (time.monotonic() - t0)
                if not warned and remaining <= 0:
                    warned = True
                    if self._on_slow:
                        self._on_slow(time.monotonic() - t0)
                self._cond.wait(timeout=max(0.05, remaining) if not warned else 0.1)
            if self._closed and item is not None:
                return False
            self._items.append(item)
            self._current_bytes += size
            self._cond.notify_all()
            return True

    def get(self, timeout: float | None = None) -> tuple[bool, bytes | None]:
        """Returns (got_item, payload). payload is None for end-of-stream sentinel."""
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        with self._cond:
            while not self._items:
                if self._closed:
                    return False, None
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False, None
                    self._cond.wait(timeout=rem)
                else:
                    self._cond.wait(timeout=0.1)
            item = self._items.popleft()
            if item is not None:
                self._current_bytes -= len(item)
            self._cond.notify_all()
            return True, item

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def wait_empty(self, timeout: float = 2.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._items:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=min(0.05, rem))
            return True
