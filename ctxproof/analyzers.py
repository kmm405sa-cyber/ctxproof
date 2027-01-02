"""Pluggable multi-language analyzer capability descriptors and dispatch."""

from __future__ import annotations

from dataclasses import dataclass

from . import astpy, lang_parsers
from .languages import (
    LEVEL_AST,
    LEVEL_DOCUMENTATION,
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
    parser_lang = lang_parsers.detect_language(path)
    if parser_lang not in {"unknown", "python"}:
        syn = lang_parsers.analyze_syntax(path, text)
        if syn.capability_level == "ast-aware":
            note = f"optional {syn.parser_backend} CST parser (not a full compiler or typechecker); {syn.note}"
        else:
            note = f"lexical tokenizer + syntax-aware extractor (not a full compiler or typechecker); {syn.note}"
        return AnalyzerOutcome(
            language=lang,
            capability_level=syn.capability_level,
            supported=syn.supported,
            symbols={sym.name: sym.line for sym in syn.symbols},
            note=note,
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
    cap_label = "documentation-links" if (support and support.level == LEVEL_DOCUMENTATION) else "unsupported"
    return AnalyzerOutcome(
        language=lang,
        capability_level=cap_label,
        supported=False,
        symbols={},
        note="no symbol extractor available for this file type",
    )


def analyze_file_semantics(path: str, text: str) -> dict[str, object]:
    """Return full AST or syntax-aware analysis details with documented limitations."""
    return lang_parsers.analyze_syntax(path, text).to_dict()


def analyzer_capabilities() -> dict[str, object]:
    """Return detailed capability and optional-parser status across supported languages."""
    return {
        "tree_sitter_available": lang_parsers.tree_sitter_available(),
        "treesitter_status": lang_parsers.treesitter_status(),
        "parsers": lang_parsers.parser_capability_matrix(),
    }
