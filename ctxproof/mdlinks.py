"""Markdown link extraction and relative-path resolution for documentation rules."""

from __future__ import annotations

import posixpath
import re
from urllib.parse import unquote

_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_FENCE_CLOSE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*$")
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
_INLINE_LINK_RE = re.compile(
    r"!?\[(?:[^\[\]\\]|\\.|\[[^\]]*\])*\]\(\s*(<[^>\n]+>|[^)\s]+)"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)"
)
_REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def iter_links(text: str):
    """Yield ``(line_number, raw_target)`` for links outside code fences/code spans."""

    fence_char: str | None = None
    fence_len = 0
    for number, line in enumerate(text.split("\n"), start=1):
        if line.endswith("\r"):
            line = line[:-1]
        if fence_char is not None:
            close = _FENCE_CLOSE_RE.match(line)
            if close and close.group(1)[0] == fence_char and len(close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            continue
        opening = _FENCE_OPEN_RE.match(line)
        if opening:
            fence_char = opening.group(1)[0]
            fence_len = len(opening.group(1))
            continue

        cleaned = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
        for match in _INLINE_LINK_RE.finditer(cleaned):
            yield number, match.group(1)
        ref = _REF_DEF_RE.match(cleaned)
        if ref:
            yield number, ref.group(1)


def clean_target(raw: str) -> str | None:
    """Normalize a raw link target; return ``None`` for external or non-file links."""

    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target:
        return None
    if target.startswith("#") or target.startswith("/"):
        return None
    if _SCHEME_RE.match(target):
        return None
    if any(ch in target for ch in "{}<>") or "$" in target:
        return None
    without_anchor = target.split("#", 1)[0].split("?", 1)[0]
    if not without_anchor:
        return None
    return unquote(without_anchor) or None


def resolve_relative(md_path: str, target: str) -> str | None:
    """Resolve ``target`` relative to ``md_path``; ``None`` if it escapes the repository."""

    base = posixpath.dirname(md_path)
    joined = posixpath.normpath(posixpath.join(base, target))
    if joined == ".":
        return ""
    if joined == ".." or joined.startswith("../"):
        return None
    return joined
