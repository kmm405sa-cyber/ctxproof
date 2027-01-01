"""Terminal- and markup-safe text normalization for untrusted repository data."""

from __future__ import annotations

import unicodedata

_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})
_LINE_SEPARATOR_CATEGORIES = frozenset({"Zl", "Zp"})
_WHITESPACE = frozenset("\r\n\t\v\f")


def clean_inline(value: object) -> str:
    """Return a single-line string with control, format and separator characters removed.

    Repository paths, commit labels and rule messages are untrusted input. Escape
    sequences (``ESC`` is a C0 control), bidi overrides and zero-width characters
    are stripped; line-breaking characters collapse to single spaces.
    """

    if value is None:
        return ""
    text = str(value)
    out: list[str] = []
    for ch in text:
        category = unicodedata.category(ch)
        if ch in _WHITESPACE or category in _LINE_SEPARATOR_CATEGORIES:
            if out and out[-1] != " ":
                out.append(" ")
            continue
        if category in _UNSAFE_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out).strip()


def has_unsafe_characters(value: object) -> bool:
    """Return True when ``value`` contains characters :func:`clean_inline` would change."""

    if value is None:
        return False
    return clean_inline(value) != str(value)
