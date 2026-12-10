"""Strictly reversible (lossless) outbound payload compression for mcp-gate v0.1.1.

Invariants:
- Zero dropped rows, zero sampling, zero head/tail truncation.
- Byte-exact round-trip guarantee: decode_text(encode_text(x)[0]) == x for every string x.
- Never modifies protocol metadata keys, InputRequiredResult, structuredContent, or errors.
- Redaction MUST run before compression so placeholders (never plaintext secrets) are folded.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .protocol import is_input_required_result

FORMAT_COLUMNAR = "mcp-gate-columnar-v1"
FORMAT_RAW = "mcp-gate-raw-v1"
META_KEY = "_mcp_gate_meta"

# Split only on \r\n or \n while preserving lone \r or exotic separators inside the line.
_LINE_KEEPENDS_RE = re.compile(r"(?:[^\r\n]|\r(?!\n))*(?:\r\n|\n)|(?:[^\r\n]|\r(?!\n))+")
_REPEAT_MARKER_RE = re.compile(
    r"^\[\.\.\. (\d+) identical lines \(L\d+\.\.L\d+\) #([0-9a-f]{8}) \.\.\.\](?:\r\n|\n)?$"
)

# Canonical JSON formatting presets matched to restore exact byte formatting on decode.
_JSON_STYLES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("compact", {"ensure_ascii": False, "separators": (",", ":")}),
    ("default", {"ensure_ascii": False, "separators": (", ", ": ")}),
    ("indent2", {"ensure_ascii": False, "indent": 2}),
    ("indent4", {"ensure_ascii": False, "indent": 4}),
    ("compact_ascii", {"ensure_ascii": True, "separators": (",", ":")}),
    ("default_ascii", {"ensure_ascii": True, "separators": (", ", ": ")}),
    ("indent2_ascii", {"ensure_ascii": True, "indent": 2}),
)
_STYLE_MAP: dict[str, dict[str, Any]] = dict(_JSON_STYLES)


def _split_lines_exact(text: str) -> list[str]:
    if not text:
        return []
    return _LINE_KEEPENDS_RE.findall(text)


def _line_digest8(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()[:8]


def _encode_identical_lines(text: str) -> str:
    lines = _split_lines_exact(text)
    if len(lines) < 3:
        return text

    out: list[str] = []
    i = 0
    line_no = 1
    n = len(lines)
    changed = False

    while i < n:
        first = lines[i]
        run_len = 1
        while i + run_len < n and lines[i + run_len] == first:
            run_len += 1

        if run_len >= 3 and (first.endswith("\n") or first.endswith("\r\n")):
            repeat_count = run_len - 1
            start_l = line_no + 1
            end_l = line_no + repeat_count
            eol = "\r\n" if first.endswith("\r\n") else "\n"
            marker = f"[... {repeat_count} identical lines (L{start_l}..L{end_l}) #{_line_digest8(first)} ...]{eol}"
            if len(marker.encode("utf-8")) < repeat_count * len(first.encode("utf-8")):
                out.append(first)
                out.append(marker)
                changed = True
            else:
                out.extend(lines[i : i + run_len])
        else:
            out.extend(lines[i : i + run_len])

        line_no += run_len
        i += run_len

    return "".join(out) if changed else text


def _decode_identical_lines(text: str) -> str:
    lines = _split_lines_exact(text)
    if not lines:
        return text

    out: list[str] = []
    changed = False
    for line in lines:
        m = _REPEAT_MARKER_RE.match(line)
        if m is not None and out:
            count = int(m.group(1))
            expected_hash = m.group(2)
            if _line_digest8(out[-1]) == expected_hash and count > 0:
                out.extend([out[-1]] * count)
                changed = True
                continue
        out.append(line)

    return "".join(out) if changed else text


def _contains_reserved_keys(node: Any) -> bool:
    if isinstance(node, dict):
        if "_format" in node or META_KEY in node:
            return True
        return any(_contains_reserved_keys(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_reserved_keys(x) for x in node)
    return False


def _fold_json_node(node: Any) -> tuple[Any, bool]:
    if isinstance(node, list):
        if len(node) >= 3 and all(isinstance(item, dict) for item in node):
            cols = list(node[0].keys())
            if len(cols) >= 2:
                cols_tuple = tuple(cols)
                if all(tuple(item.keys()) == cols_tuple for item in node):
                    rows: list[list[Any]] = []
                    for item in node:
                        row_vals: list[Any] = []
                        for col in cols:
                            val, _ = _fold_json_node(item[col])
                            row_vals.append(val)
                        rows.append(row_vals)
                    return (
                        {
                            "_format": FORMAT_COLUMNAR,
                            "columns": cols,
                            "total_rows": len(rows),
                            "rows": rows,
                        },
                        True,
                    )
        any_sub = False
        folded_list = []
        for item in node:
            f_item, sub_changed = _fold_json_node(item)
            any_sub = any_sub or sub_changed
            folded_list.append(f_item)
        return folded_list, any_sub

    if isinstance(node, dict):
        any_sub = False
        folded_dict: dict[str, Any] = {}
        for k, v in node.items():
            f_val, sub_changed = _fold_json_node(v)
            any_sub = any_sub or sub_changed
            folded_dict[k] = f_val
        return folded_dict, any_sub

    return node, False


def _unfold_json_node(node: Any) -> Any:
    if isinstance(node, list):
        return [_unfold_json_node(x) for x in node]
    if isinstance(node, dict):
        if (
            node.get("_format") == FORMAT_COLUMNAR
            and isinstance(node.get("columns"), list)
            and isinstance(node.get("rows"), list)
            and isinstance(node.get("total_rows"), int)
        ):
            cols = node["columns"]
            rows = node["rows"]
            if (
                node["total_rows"] == len(rows)
                and all(isinstance(c, str) for c in cols)
                and all(isinstance(r, list) and len(r) == len(cols) for r in rows)
            ):
                restored: list[dict[str, Any]] = []
                for row in rows:
                    obj: dict[str, Any] = {}
                    for col, val in zip(cols, row):
                        obj[col] = _unfold_json_node(val)
                    restored.append(obj)
                return restored
        return {k: _unfold_json_node(v) for k, v in node.items()}
    return node


def _encode_json_columnar(text: str) -> str | None:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in ("{", "["):
        return None
    if len(stripped) != len(text):
        return None

    trail = ""
    body = text
    if body.endswith("\r\n"):
        trail = "\r\n"
        body = body[:-2]
    elif body.endswith("\n"):
        trail = "\n"
        body = body[:-1]

    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None

    if _contains_reserved_keys(parsed):
        return None

    matched_style: str | None = None
    for style_name, kwargs in _JSON_STYLES:
        try:
            rendered = json.dumps(parsed, allow_nan=False, **kwargs)
        except (TypeError, ValueError):
            continue
        if rendered == body:
            matched_style = style_name
            break

    if matched_style is None:
        return None

    folded, did_fold = _fold_json_node(parsed)
    if not did_fold or not isinstance(folded, dict):
        return None

    if matched_style != "compact" or trail:
        folded[META_KEY] = {"style": matched_style, "trail": trail}

    encoded = json.dumps(folded, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) >= len(text.encode("utf-8")):
        return None
    return encoded


def _decode_json_columnar(text: str) -> str | None:
    if not text or text[0] != "{":
        return None
    if FORMAT_COLUMNAR not in text and FORMAT_RAW not in text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, dict):
        return None

    if (
        parsed.get("_format") == FORMAT_RAW
        and set(parsed.keys()) == {"_format", "raw"}
        and isinstance(parsed.get("raw"), str)
    ):
        return parsed["raw"]

    meta = parsed.pop(META_KEY, None)
    style = "compact"
    trail = ""
    if isinstance(meta, dict):
        maybe_style = meta.get("style")
        maybe_trail = meta.get("trail")
        if isinstance(maybe_style, str) and maybe_style in _STYLE_MAP:
            style = maybe_style
        if isinstance(maybe_trail, str) and maybe_trail in ("", "\n", "\r\n"):
            trail = maybe_trail

    unfolded = _unfold_json_node(parsed)
    if unfolded == parsed and meta is None:
        return None

    kwargs = _STYLE_MAP[style]
    return json.dumps(unfolded, allow_nan=False, **kwargs) + trail


def decode_text(text: str) -> str:
    """Invert encode_text() byte-for-byte."""
    decoded_json = _decode_json_columnar(text)
    if decoded_json is not None:
        return decoded_json
    return _decode_identical_lines(text)


def encode_text(text: str) -> tuple[str, bool]:
    """Compress text losslessly if smaller and verify byte-exact decode(encode(text)) == text.

    Returns (output_text, was_compressed).
    """
    if not text:
        return text, False

    orig_bytes = len(text.encode("utf-8"))
    best = text
    best_bytes = orig_bytes

    col_candidate = _encode_json_columnar(text)
    if col_candidate is not None:
        c_bytes = len(col_candidate.encode("utf-8"))
        if c_bytes < best_bytes and decode_text(col_candidate) == text:
            best = col_candidate
            best_bytes = c_bytes

    line_candidate = _encode_identical_lines(text)
    if line_candidate != text:
        l_bytes = len(line_candidate.encode("utf-8"))
        if l_bytes < best_bytes and decode_text(line_candidate) == text:
            best = line_candidate
            best_bytes = l_bytes

    if best != text:
        return best, True

    # Safety fallback in the rare case raw input itself mimics a decodeable marker sequence.
    if decode_text(text) != text:
        wrapped = json.dumps(
            {"_format": FORMAT_RAW, "raw": text},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return wrapped, False

    return text, False


def compress_outbound_message(
    msg: dict[str, Any],
    *,
    mutate: bool,
) -> tuple[bool, int, int]:
    """Compress `result.content[].text` items in-place (if `mutate=True`) using reversible codecs.

    MUST run AFTER secret redaction. Never mutates errors, InputRequiredResult,
    structuredContent, isError, or 2026-07-28 result metadata.
    Returns (was_mutated, bytes_before, bytes_after).
    """
    if "error" in msg:
        return False, 0, 0

    result = msg.get("result")
    if not isinstance(result, dict):
        return False, 0, 0
    if is_input_required_result(result):
        return False, 0, 0

    content = result.get("content")
    if not isinstance(content, list):
        return False, 0, 0

    total_before = 0
    total_after = 0
    any_mutated = False

    for item in content:
        if not isinstance(item, dict):
            continue
        if item.get("type") != "text":
            continue
        text = item.get("text")
        if not isinstance(text, str):
            continue

        b_before = len(text.encode("utf-8"))
        encoded, was_compressed = encode_text(text)
        b_after = len(encoded.encode("utf-8")) if was_compressed else b_before
        total_before += b_before
        total_after += b_after
        if mutate and was_compressed and b_after < b_before:
            item["text"] = encoded
            any_mutated = True

    return any_mutated, total_before, total_after
