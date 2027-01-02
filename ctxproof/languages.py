"""Language capability registry: what CTXPROOF actually analyzes per language.

Every entry states the highest analysis level available. Rules must not claim
deeper understanding than the level recorded here.
"""

from __future__ import annotations

from dataclasses import dataclass

from .paths import suffix

LEVEL_TEXT_PATTERN = "line-pattern"
LEVEL_AST = "ast"
LEVEL_DOCUMENTATION = "documentation-links"


@dataclass(frozen=True)
class LanguageSupport:
    language: str
    extensions: tuple[str, ...]
    level: str
    notes: str

    def to_dict(self) -> dict[str, object]:
        return {
            "language": self.language,
            "extensions": list(self.extensions),
            "level": self.level,
            "notes": self.notes,
        }


_LINE = "Line-oriented pattern matching and diff rules; no AST or data-flow analysis."
_SYNTAX_TS = (
    "Syntax-aware lexical tokenizer and diff rules in zero-dep core; no AST or "
    "data-flow analysis without optional Tree-sitter grammar packages."
)
_SYNTAX_ONLY = (
    "Syntax-aware lexical tokenizer and diff rules; no AST or data-flow analysis in "
    "core (optional Tree-sitter CST supported when supplied by language pack or loader)."
)
_PY = "Python standard-library AST for syntax, security nodes, signatures, imports, and symbols; other rules remain line-oriented."

LANGUAGES: tuple[LanguageSupport, ...] = (
    LanguageSupport("Python", (".py",), LEVEL_AST, _PY),
    LanguageSupport("Python stubs", (".pyi",), LEVEL_AST, _PY),
    LanguageSupport("JavaScript", (".js", ".mjs", ".cjs", ".jsx"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("TypeScript", (".ts", ".tsx"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Go", (".go"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Rust", (".rs",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("C", (".c", ".h"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("C++", (".cc", ".cpp", ".hpp"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("C#", (".cs",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Java", (".java"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Kotlin", (".kt", ".kts"), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport("Ruby", (".rb",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("PHP", (".php",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Swift", (".swift",), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport("Scala", (".scala",), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport("Shell", (".sh", ".bash", ".zsh"), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("PowerShell", (".ps1", ".psm1"), LEVEL_TEXT_PATTERN, _SYNTAX_ONLY),
    LanguageSupport("Lua", (".lua",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Luau", (".luau",), LEVEL_TEXT_PATTERN, _SYNTAX_ONLY),
    LanguageSupport("SQL", (".sql",), LEVEL_TEXT_PATTERN, _SYNTAX_TS),
    LanguageSupport("Dart", (".dart",), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport("Vue", (".vue",), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport("Svelte", (".svelte",), LEVEL_TEXT_PATTERN, _LINE),
    LanguageSupport(
        "Markdown / MDX",
        (".md", ".markdown", ".mdx"),
        LEVEL_DOCUMENTATION,
        "Relative link resolution, removed-symbol mentions, flag drift, and deleted-link checks.",
    ),
    LanguageSupport(
        "reStructuredText",
        (".rst",),
        LEVEL_DOCUMENTATION,
        "Documented as a documentation file; link resolution inside reStructuredText is not implemented.",
    ),
)

_BY_SUFFIX: dict[str, LanguageSupport] = {
    extension: support for support in LANGUAGES for extension in support.extensions
}


def support_for(path: str) -> LanguageSupport | None:
    """Return the registered capability for ``path`` or ``None`` when unknown."""

    return _BY_SUFFIX.get(suffix(path))


def capability_matrix() -> list[dict[str, object]]:
    """Return a deterministic, JSON-serializable capability matrix."""

    return [support.to_dict() for support in LANGUAGES]


def analyze_changes(changes) -> dict[str, object]:
    """Summarize which registered languages the change touches and at what level."""

    grouped: dict[str, dict[str, object]] = {}
    unregistered = 0
    for change in changes.files:
        if change.is_deleted:
            continue
        support = support_for(change.path)
        if support is None:
            unregistered += 1
            continue
        entry = grouped.setdefault(
            support.language,
            {"language": support.language, "level": support.level, "files": 0},
        )
        entry["files"] = int(entry["files"]) + 1
    languages = sorted(grouped.values(), key=lambda item: str(item["language"]))
    return {"languages": languages, "unregistered_files": unregistered}
