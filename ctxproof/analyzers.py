"""Pluggable multi-language analyzer capability descriptors and dispatch."""

from __future__ import annotations

from dataclasses import dataclass

from . import astpy
from .languages import (
    LEVEL_AST,
    LEVEL_DOCUMENTATION,
    LEVEL_SYNTAX,
    LEVEL_TEXT_PATTERN,
    support_for,
)
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction


@dataclass(frozen=True)
class AnalyzerOutcome:
    """Normalized symbol/danger result tagged with explicit capability level."""

    language: str
    capability_level: str  # "ast-aware" | "syntax-aware" | "text-based" | "documentation-links" | "unsupported"
    supported: bool
    symbols: dict[str, int | None]
    note: str = ""


def extract_symbols_for_path(path: str, text: str) -> AnalyzerOutcome:
    """Extract defined symbols honestly according to the language's registered analyzer."""

    support = support_for(path)
    lang = support.language if support else "Unregistered"
    if support and support.level == LEVEL_AST:
        parsed = astpy.parse_source(text)
        if parsed.tree is None:
            return AnalyzerOutcome(
                language=lang,
                capability_level="ast-aware",
                supported=True,
                symbols={},
                note=f"parse failed ({parsed.error_kind or 'error'})",
            )
        return AnalyzerOutcome(
            language=lang,
            capability_level="ast-aware",
            supported=True,
            symbols={name: line for name, line in astpy.defined_symbols(parsed.tree).items()},
        )
    if supports_symbol_extraction(path):
        names = defined_symbols_in_text(path, text)
        return AnalyzerOutcome(
            language=lang,
            capability_level="text-based",
            supported=True,
            symbols={name: None for name in names},
            note="extracted with line patterns; not a full parser",
        )
    cap_label = "documentation-links" if (support and support.level == LEVEL_DOCUMENTATION) else (
        "syntax-aware" if (support and support.level == LEVEL_SYNTAX) else "unsupported"
    )
    return AnalyzerOutcome(
        language=lang,
        capability_level=cap_label,
        supported=False,
        symbols={},
        note="no symbol extractor available for this file type",
    )
