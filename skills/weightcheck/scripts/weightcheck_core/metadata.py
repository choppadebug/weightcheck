"""Bounded GGUF v2/v3 inventory and inert template comparison. No evaluation."""

import re
import struct
from pathlib import Path

from .common import MAX_TEXT, MIB, Failure, finding, require, strict_json

HEADER = 32 * MIB
SIDE = {
    "tokenizer_config.json": "tokenizer",
    "chat_template.jinja": "template",
    "config.json": "config",
    "Modelfile": "modelfile",
    "README.md": "card",
}
SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}


def kind(path):
    if path.suffix.lower() == ".gguf":
        return "gguf"
    if path.suffix.lower() == ".modelfile":
        return "modelfile"
    return SIDE.get(path.name, "unsupported")


def gguf(data: bytes, size: int):
    pos = 0
    budget = 1_000_000

    def take(n):
        nonlocal pos
        pos += n
        require(pos <= len(data), "HEADER_TRUNCATED_OR_LIMIT", "INCOMPLETE")
        return data[pos - n : pos]

    def u32():
        return int.from_bytes(take(4), "little")

    def u64():
        return int.from_bytes(take(8), "little")

    def string(limit=MAX_TEXT):
        length = u64()
        require(length <= limit, "METADATA_LIMIT", "INCOMPLETE")
        return take(length)

    def value(t):
        nonlocal budget
        if t == 8:
            return string()
        if t == 9:
            subtype, count = u32(), u64()
            budget -= count
            require(budget >= 0 and subtype in (*SIZES, 8), "ARRAY_LIMIT", "INCOMPLETE")
            if subtype == 8:
                for _ in range(count):
                    string()
            else:
                take(count * SIZES[subtype])
            return None
        require(t in SIZES, "GGUF_TYPE")
        return take(SIZES[t])

    require(take(4) == b"GGUF" and u32() in (2, 3), "GGUF_HEADER")
    tensors, entries = u64(), u64()
    require(0 < tensors <= 100000 and 0 < entries <= 65536, "GGUF_COUNTS")
    seen = set()
    template = None
    alignment = 32
    for _ in range(entries):
        key = string(1024).decode()
        require(key and key not in seen, "DUPLICATE_METADATA", "BLOCK")
        seen.add(key)
        t = u32()
        raw = value(t)
        if key.startswith("tokenizer.chat_template"):
            require(
                key == "tokenizer.chat_template" and t == 8,
                "MULTIPLE_OR_COMPLEX_TEMPLATES",
                "INCOMPLETE",
            )
            template = raw.decode()
        if key == "general.alignment":
            require(t == 4, "GGUF_ALIGNMENT")
            alignment = struct.unpack("<I", raw)[0]
            require(0 < alignment <= 65536 and alignment & (alignment - 1) == 0, "GGUF_ALIGNMENT")
        if key == "split.count":
            require(raw and int.from_bytes(raw, "little") == 1, "SPLIT_MODEL", "INCOMPLETE")
    largest = 0
    for _ in range(tensors):
        require(string(1024), "TENSOR_NAME")
        dims = u32()
        require(1 <= dims <= 4 and all(u64() for _ in range(dims)), "TENSOR_SHAPE")
        u32()
        offset = u64()
        require(offset % alignment == 0, "TENSOR_ALIGNMENT")
        largest = max(largest, offset)
    require(
        ((pos + alignment - 1) // alignment) * alignment + largest < size,
        "TENSOR_TRUNCATED",
        "INCOMPLETE",
    )
    require(template and template.strip(), "MISSING_TEMPLATE", "INCOMPLETE")
    return template


def extract(r, data, fmt, size, scope):
    if fmt == "gguf":
        return gguf(data, size)
    text = data.decode("utf-8-sig")
    require(text.strip() and "\0" not in text, "INVALID_TEXT")
    if fmt in ("config", "tokenizer"):
        obj = strict_json(text)
        require(isinstance(obj, dict), "CONFIG_FORMAT")
        if "auto_map" in obj:
            finding(r, "CUSTOM_CODE_REFERENCE", "REVIEW", scope)
        tpl = obj.get("chat_template")
        require(tpl is None or isinstance(tpl, str), "COMPLEX_TEMPLATE", "INCOMPLETE")
        return tpl
    if fmt == "modelfile":
        require(re.search(r"(?im)^[ \t]*FROM[ \t]+\S", text), "MISSING_FROM")
        if re.search(r"(?im)^[ \t]*(SYSTEM|MESSAGE|ADAPTER)[ \t]", text):
            finding(r, "MODELFILE_BEHAVIOR", "REVIEW", scope)
        match = re.search(r'(?im)^[ \t]*TEMPLATE[ \t]+(?:"""([\s\S]*?)"""|([^\r\n]+))', text)
        if match:
            finding(r, "MODELFILE_OVERRIDE", "REVIEW", scope)
            return match[1] or match[2]
    if fmt == "template":
        return text
    return None


def compare(r, left, right, source, scope, *, required=True, sha=None, failed=False):
    if failed or not (left and left.strip() and right and right.strip()):
        result = (
            "failed"
            if failed
            else "missing"
            if required or source in ("tokenizer", "template")
            else "inapplicable"
        )
        if required:
            finding(r, "COMPARISON_UNAVAILABLE", "INCOMPLETE", scope)
    elif left == right:
        result = "exact"
    elif left.replace("\r\n", "\n") == right.replace("\r\n", "\n"):
        result = "line_endings"
    else:
        result = "different"
        for label, pat in [
            ("EXTERNAL_REFERENCE", r"https?://[^\s<>]+"),
            ("SYSTEM_MARKER", r"\bsystem\b"),
            ("TOOL_MARKER", r"\b(?:tools?|tool_calls?|function_call)\b"),
        ]:
            a = re.findall(pat, left, re.I)
            b = re.findall(pat, right, re.I)
            if a != b:
                result = "suspicious_change"
                finding(r, label + "_DELTA", "REVIEW", scope)
        finding(r, "TEMPLATE_DIFFERENCE", "REVIEW", scope)
    r["comparisons"].append(
        dict(reference=source, result=result, scope=scope, required=required, sha256=sha)
    )


def inspect_bytes(r, data, fmt, size, scope):
    try:
        return extract(r, data, fmt, size, scope)
    except Failure as err:
        finding(r, err.code, err.verdict, scope, format=fmt)
    except (ValueError, TypeError, RecursionError):
        finding(r, "INVALID_METADATA", "ERROR", scope, format=fmt)
    return None


def evidence(path: Path):
    """For a human at a terminal only. Keep control characters escaped."""
    with path.open("rb") as stream:
        raw = stream.read(HEADER if kind(path) == "gguf" else MAX_TEXT)
    text = gguf(raw, path.stat().st_size) if kind(path) == "gguf" else raw.decode()
    return ascii(text[:2048])
