"""High-speed secret redactor with C-level anchor pre-filtering and session-salted HMAC placeholders."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
from typing import Any

from .protocol import EXCLUDED_SCAN_KEYS, is_input_required_result, is_unsupported_version_error


@dataclass(frozen=True, slots=True)
class _PatternSpec:
    kind: str
    anchors: tuple[str, ...]
    regex: re.Pattern[str]
    require_left_boundary: bool = True


# Every built-in pattern starts with a concrete literal prefix (so CPython's SRE engine uses
# C-level fastsearch jumps instead of per-character NFA backtracking) AND is gated by fast
# C-level `anchor in text` pre-checks. Left word-boundary is checked in O(1) in Python so
# leading `\b` never disables SRE's literal prefix optimization!
_BUILTIN_SPECS: tuple[_PatternSpec, ...] = (
    _PatternSpec(
        "PEM_PRIVATE_KEY",
        ("PRIVATE KEY-----",),
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        require_left_boundary=False,
    ),
    _PatternSpec("XAI_KEY", ("xai-",), re.compile(r"xai-[A-Za-z0-9_-]{24,128}\b")),
    _PatternSpec("ANTHROPIC_KEY", ("sk-ant-",), re.compile(r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{24,128}\b")),
    _PatternSpec("OPENAI_KEY", ("sk-",), re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,128}\b")),
    _PatternSpec("GITHUB_PAT_FINE", ("github_pat_",), re.compile(r"github_pat_[A-Za-z0-9_]{36,120}\b")),
    _PatternSpec(
        "GITHUB_TOKEN",
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,64}\b"),
    ),
    _PatternSpec("AWS_ACCESS_KEY", ("AKIA", "ASIA"), re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    _PatternSpec("SLACK_TOKEN", ("xox",), re.compile(r"xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{16,64}\b")),
    _PatternSpec("STRIPE_KEY", ("_live_", "_test_"), re.compile(r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,99}\b")),
    _PatternSpec(
        "JWT",
        ("eyJ",),
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b"),
    ),
    _PatternSpec(
        "DB_URI_SECRET",
        ("://",),
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@]{1,64}:[^/\s@]{4,128}@[^\s\"'`<>]+"
        ),
    ),
    _PatternSpec("GOOGLE_API_KEY", ("AIza",), re.compile(r"AIza[0-9A-Za-z_-]{35}\b")),
)


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


@dataclass(slots=True)
class RedactionFinding:
    kind: str
    hmac_id: str
    matched_length: int
    line_no: int
    channel: str  # "content" | "structuredContent" | "error" | "stderr"


class SecretRedactor:
    """Fast anchor-gated secret redactor with per-session random HMAC-SHA256 salt."""

    def __init__(
        self,
        custom_patterns: dict[str, str] | None = None,
        *,
        session_salt: bytes | None = None,
    ) -> None:
        self._salt = session_salt if session_salt is not None else secrets.token_bytes(16)
        self._specs: list[_PatternSpec] = list(_BUILTIN_SPECS)
        self._custom_specs: list[_PatternSpec] = []
        if custom_patterns:
            for name, regex_str in custom_patterns.items():
                clean_name = re.sub(r"[^A-Za-z0-9_]", "_", str(name).upper()).strip("_") or "CUSTOM"
                if clean_name[0].isdigit():
                    clean_name = f"CUSTOM_{clean_name}"
                spec = _PatternSpec(
                    clean_name, (), re.compile(regex_str), require_left_boundary=False
                )
                self._custom_specs.append(spec)
        self.pattern_names: tuple[str, ...] = tuple(
            s.kind for s in (*self._specs, *self._custom_specs)
        )

    def _hmac_tag(self, raw_secret: str) -> str:
        return hmac.new(self._salt, raw_secret.encode("utf-8"), hashlib.sha256).hexdigest()[:6]

    def _active_specs(self, text: str) -> list[_PatternSpec]:
        """C-speed `in` anchor filter: skips all non-present patterns in microseconds."""
        active: list[_PatternSpec] = []
        for spec in self._specs:
            for anchor in spec.anchors:
                if anchor in text:
                    active.append(spec)
                    break
        if self._custom_specs:
            active.extend(self._custom_specs)
        return active

    def _find_matches(self, text: str, specs: list[_PatternSpec]) -> list[tuple[int, int, str, str]]:
        """Collect non-overlapping matches (start, end, kind, raw_text) ordered by start."""
        raw_hits: list[tuple[int, int, int, str, str]] = []
        for priority, spec in enumerate(specs):
            # Extra fast-path for DB_URI_SECRET: only run regex if '@' also exists in text
            if spec.kind == "DB_URI_SECRET" and "@" not in text:
                continue
            for m in spec.regex.finditer(text):
                start, end = m.span()
                if spec.require_left_boundary and start > 0 and _is_word_char(text[start - 1]):
                    continue
                raw_hits.append((start, -(end - start), priority, spec.kind, m.group(0)))

        if not raw_hits:
            return []

        raw_hits.sort()
        merged: list[tuple[int, int, str, str]] = []
        cursor = -1
        for start, neg_len, _prio, kind, val in raw_hits:
            end = start - neg_len
            if start < cursor:
                continue
            merged.append((start, end, kind, val))
            cursor = end
        return merged

    def scan_text(self, text: str, *, channel: str = "content") -> list[RedactionFinding]:
        """Read-only detection without modifying text (used in inspect mode)."""
        if not text:
            return []
        specs = self._active_specs(text)
        if not specs:
            return []
        hits = self._find_matches(text, specs)
        if not hits:
            return []
        findings: list[RedactionFinding] = []
        last_pos = 0
        line_no = 1
        for start, _end, kind, val in hits:
            line_no += text.count("\n", last_pos, start)
            last_pos = start
            findings.append(
                RedactionFinding(
                    kind=kind,
                    hmac_id=self._hmac_tag(val),
                    matched_length=len(val),
                    line_no=line_no,
                    channel=channel,
                )
            )
        return findings

    def redact_text(self, text: str, *, channel: str = "content") -> tuple[str, list[RedactionFinding]]:
        """Fast anchor-gated redaction returning (redacted_text, findings)."""
        if not text:
            return text, []
        specs = self._active_specs(text)
        if not specs:
            return text, []
        hits = self._find_matches(text, specs)
        if not hits:
            return text, []

        parts: list[str] = []
        findings: list[RedactionFinding] = []
        prev = 0
        last_nl_pos = 0
        line_no = 1
        for start, end, kind, val in hits:
            line_no += text.count("\n", last_nl_pos, start)
            last_nl_pos = start
            hid = self._hmac_tag(val)
            parts.append(text[prev:start])
            parts.append(f"[REDACTED:{kind}:{hid}]")
            prev = end
            findings.append(
                RedactionFinding(
                    kind=kind,
                    hmac_id=hid,
                    matched_length=len(val),
                    line_no=line_no,
                    channel=channel,
                )
            )
        parts.append(text[prev:])
        return "".join(parts), findings

    def _walk_json_strings(
        self,
        obj: Any,
        *,
        channel: str,
        mutate: bool,
        findings: list[RedactionFinding],
    ) -> tuple[Any, bool]:
        """Recursively traverse JSON values, touching ONLY strings and skipping protocol keys."""
        if isinstance(obj, str):
            if mutate:
                new_val, found = self.redact_text(obj, channel=channel)
                if found:
                    findings.extend(found)
                    return new_val, True
                return obj, False
            found = self.scan_text(obj, channel=channel)
            if found:
                findings.extend(found)
            return obj, False

        if isinstance(obj, list):
            changed = False
            for idx, item in enumerate(obj):
                new_item, item_changed = self._walk_json_strings(
                    item, channel=channel, mutate=mutate, findings=findings
                )
                if mutate and item_changed:
                    obj[idx] = new_item
                    changed = True
            return obj, changed

        if isinstance(obj, dict):
            changed = False
            for key, val in obj.items():
                if key in EXCLUDED_SCAN_KEYS:
                    continue
                new_val, val_changed = self._walk_json_strings(
                    val, channel=channel, mutate=mutate, findings=findings
                )
                if mutate and val_changed:
                    obj[key] = new_val
                    changed = True
            return obj, changed

        return obj, False

    def process_outbound_message(
        self,
        msg: dict[str, Any],
        *,
        mutate: bool,
    ) -> tuple[bool, list[RedactionFinding]]:
        """Scan or in-place redact a server->client JSON-RPC response message.

        Returns (was_mutated, findings). Preserves all unknown and 2026-07-28 fields.
        """
        findings: list[RedactionFinding] = []
        mutated = False

        if is_unsupported_version_error(msg):
            return False, findings

        err = msg.get("error")
        if isinstance(err, dict):
            err_msg = err.get("message")
            if isinstance(err_msg, str):
                if mutate:
                    new_msg, found = self.redact_text(err_msg, channel="error")
                    if found:
                        err["message"] = new_msg
                        findings.extend(found)
                        mutated = True
                else:
                    findings.extend(self.scan_text(err_msg, channel="error"))
            if "data" in err:
                new_data, data_changed = self._walk_json_strings(
                    err["data"], channel="error", mutate=mutate, findings=findings
                )
                if mutate and data_changed:
                    err["data"] = new_data
                    mutated = True
            return mutated, findings

        result = msg.get("result")
        if not isinstance(result, dict):
            return False, findings

        if is_input_required_result(result):
            return False, findings

        content = result.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text" and isinstance(block.get("text"), str):
                    if mutate:
                        new_text, found = self.redact_text(block["text"], channel="content")
                        if found:
                            block["text"] = new_text
                            findings.extend(found)
                            mutated = True
                    else:
                        findings.extend(self.scan_text(block["text"], channel="content"))

        if "structuredContent" in result:
            new_sc, sc_changed = self._walk_json_strings(
                result["structuredContent"],
                channel="structuredContent",
                mutate=mutate,
                findings=findings,
            )
            if mutate and sc_changed:
                result["structuredContent"] = new_sc
                mutated = True

        return mutated, findings
