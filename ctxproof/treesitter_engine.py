"""Optional zero-core-dependency Tree-sitter CST engine (>= 0.22 API).

Detects ``tree_sitter`` and per-language grammar packages (plus optional
``tree_sitter_language_pack`` / ``tree_sitter_languages``) dynamically via
``importlib.util.find_spec`` without adding any mandatory runtime dependency.
Provides a pluggable parser/node protocol, iterative depth/node/byte/line-bounded
CST traversal, and structured extraction of declarations, imports, exception
handlers, weak test assertions, and dangerous sinks.

Returns ``None`` cleanly whenever runtime bindings, grammars, budgets, or CST
syntax are unavailable or unusable so ``ctxproof.lang_parsers.analyze_syntax``
falls back seamlessly to ``python-stdlib-ast`` or ``ctxproof-lexer-v1``.
"""

from __future__ import annotations

import importlib
import importlib.util
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Protocol, runtime_checkable

from .budgets import DEFAULT_BUDGET, ResourceLimitError
from .lang_parsers import (
    ExceptionHandlerFinding,
    ParsedImport,
    ParsedSymbol,
    WeakAssertionFinding,
)

DEFAULT_MAX_BYTES = 512_000
DEFAULT_MAX_LINES = DEFAULT_BUDGET.max_ast_lines
DEFAULT_MAX_NODES = DEFAULT_BUDGET.max_ast_nodes
DEFAULT_MAX_DEPTH = 256
MIN_TREESITTER_VERSION: tuple[int, int] = (0, 22)

TREESITTER_PACKAGE_MAP: dict[str, str] = {
    "bash": "tree_sitter_bash",
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "csharp": "tree_sitter_c_sharp",
    "go": "tree_sitter_go",
    "java": "tree_sitter_java",
    "javascript": "tree_sitter_javascript",
    "lua": "tree_sitter_lua",
    "php": "tree_sitter_php",
    "python": "tree_sitter_python",
    "ruby": "tree_sitter_ruby",
    "rust": "tree_sitter_rust",
    "sql": "tree_sitter_sql",
    "typescript": "tree_sitter_typescript",
}

SUPPORTED_TREESITTER_LANGUAGES: tuple[str, ...] = tuple(sorted(TREESITTER_PACKAGE_MAP))

_PACK_LANGUAGE_ALIASES: dict[str, tuple[str, ...]] = {
    "bash": ("bash", "sh"),
    "c": ("c",),
    "cpp": ("cpp", "c++"),
    "csharp": ("c_sharp", "csharp"),
    "go": ("go",),
    "java": ("java",),
    "javascript": ("javascript", "js"),
    "lua": ("lua",),
    "luau": ("luau",),
    "php": ("php",),
    "powershell": ("powershell",),
    "python": ("python",),
    "ruby": ("ruby",),
    "rust": ("rust",),
    "sql": ("sql",),
    "typescript": ("typescript", "tsx"),
}

_LANG_ALIASES: dict[str, str] = {
    "js": "javascript",
    "jsx": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "mts": "typescript",
    "cts": "typescript",
    "c#": "csharp",
    "cs": "csharp",
    "c_sharp": "csharp",
    "c++": "cpp",
    "cc": "cpp",
    "cxx": "cpp",
    "hpp": "cpp",
    "sh": "bash",
    "zsh": "bash",
    "ps": "powershell",
    "pwsh": "powershell",
    "ps1": "powershell",
    "py": "python",
    "pyw": "python",
    "pyi": "python",
    "rb": "ruby",
    "rs": "rust",
}

_EXT_MAP: dict[str, tuple[str, str]] = {
    ".py": ("python", ""),
    ".pyw": ("python", ""),
    ".pyi": ("python", ""),
    ".js": ("javascript", ""),
    ".jsx": ("javascript", ""),
    ".mjs": ("javascript", ""),
    ".cjs": ("javascript", ""),
    ".ts": ("typescript", "typescript"),
    ".mts": ("typescript", "typescript"),
    ".cts": ("typescript", "typescript"),
    ".tsx": ("typescript", "tsx"),
    ".go": ("go", ""),
    ".rs": ("rust", ""),
    ".java": ("java", ""),
    ".c": ("c", ""),
    ".h": ("c", ""),
    ".cc": ("cpp", ""),
    ".cpp": ("cpp", ""),
    ".cxx": ("cpp", ""),
    ".hpp": ("cpp", ""),
    ".hh": ("cpp", ""),
    ".hxx": ("cpp", ""),
    ".cs": ("csharp", ""),
    ".rb": ("ruby", ""),
    ".php": ("php", ""),
    ".sh": ("bash", ""),
    ".bash": ("bash", ""),
    ".zsh": ("bash", ""),
    ".ps1": ("powershell", ""),
    ".psm1": ("powershell", ""),
    ".psd1": ("powershell", ""),
    ".lua": ("lua", ""),
    ".luau": ("luau", ""),
    ".sql": ("sql", ""),
}

_COMMENT_NODE_TYPES = frozenset({"comment", "line_comment", "block_comment"})
_STRING_LEAF_TYPES = frozenset(
    {
        "string",
        "string_literal",
        "interpreted_string_literal",
        "raw_string_literal",
        "system_lib_string",
        "char_literal",
        "character",
        "regex",
        "regex_pattern",
    }
)
_NOOP_PY_NODE_TYPES = frozenset({"pass_statement", "comment", "ellipsis"})
_IDENT_NODE_TYPES = (
    "identifier",
    "property_identifier",
    "field_identifier",
    "type_identifier",
    "namespace_identifier",
    "dotted_name",
    "name",
    "word",
)
_PARAM_NODE_TYPES = ("parameters", "formal_parameters", "parameter_list")
_BLOCK_NODE_TYPES = (
    "statement_block",
    "block",
    "compound_statement",
    "body",
    "do_block",
)


class TreeSitterLimitError(ResourceLimitError):
    """Raised when a CST exceeds byte, line, node, or nesting-depth budgets."""


@runtime_checkable
class CSTNodeProtocol(Protocol):
    """Structural protocol matching ``tree_sitter.Node`` (>= 0.22) and test mocks."""

    type: str
    text: bytes | str | None
    start_point: tuple[int, int]
    end_point: tuple[int, int]
    children: Sequence[CSTNodeProtocol]

    def child_by_field_name(self, name: str) -> CSTNodeProtocol | None: ...


@runtime_checkable
class CSTTreeProtocol(Protocol):
    """Structural protocol matching ``tree_sitter.Tree``."""

    root_node: CSTNodeProtocol


@runtime_checkable
class TreeSitterParserProtocol(Protocol):
    """Structural protocol matching ``tree_sitter.Parser``."""

    def parse(self, source: bytes) -> CSTTreeProtocol: ...


@runtime_checkable
class TreeSitterLoaderProtocol(Protocol):
    """Optional pluggable loader returning a Tree-sitter parser or language."""

    def get_parser(self, language: str) -> TreeSitterParserProtocol | None: ...


@dataclass(frozen=True)
class TreeSitterStatus:
    """Detection summary for optional Tree-sitter bindings and grammar packages."""

    runtime_available: bool
    installed_languages: tuple[str, ...]
    missing_languages: tuple[str, ...]
    language_pack_available: bool = False
    legacy_languages_available: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "runtime_available": self.runtime_available,
            "installed_languages": list(self.installed_languages),
            "missing_languages": list(self.missing_languages),
            "language_pack_available": self.language_pack_available,
            "legacy_languages_available": self.legacy_languages_available,
            "supported_languages": list(SUPPORTED_TREESITTER_LANGUAGES),
        }


def _module_available(module_name: str) -> bool:
    if module_name in sys.modules and sys.modules[module_name] is None:
        return False
    try:
        return importlib.util.find_spec(module_name) is not None
    except ValueError:
        return sys.modules.get(module_name) is not None
    except (ImportError, AttributeError):
        return False


def _parse_version_tuple(raw: object) -> tuple[int, ...] | None:
    if not isinstance(raw, str):
        return None
    parts = re.findall(r"\d+", raw)
    if len(parts) < 2:
        return None
    return tuple(int(p) for p in parts[:3])


def _runtime_version_ok() -> bool:
    if not _module_available("tree_sitter"):
        return False
    try:
        mod = importlib.import_module("tree_sitter")
    except ImportError:
        # Mocked importlib.util.find_spec without a concrete module in sys.modules.
        return True
    except Exception:
        return False
    ver = _parse_version_tuple(getattr(mod, "__version__", None))
    if ver is not None and ver < MIN_TREESITTER_VERSION:
        return False
    return True


def _load_runtime_module() -> Any | None:
    if not _module_available("tree_sitter"):
        return None
    try:
        mod = importlib.import_module("tree_sitter")
    except Exception:
        return None
    ver = _parse_version_tuple(getattr(mod, "__version__", None))
    if ver is not None and ver < MIN_TREESITTER_VERSION:
        return None
    if getattr(mod, "Language", None) is None or getattr(mod, "Parser", None) is None:
        return None
    return mod


def _probe_pack_languages(pack_name: str, ts_mod: Any | None) -> set[str]:
    found: set[str] = set()
    if not _module_available(pack_name):
        return found
    try:
        pack = importlib.import_module(pack_name)
    except Exception:
        return found

    get_parser = getattr(pack, "get_parser", None)
    get_language = getattr(pack, "get_language", None)
    if not callable(get_parser) and not (callable(get_language) and ts_mod is not None):
        return found

    for lang, aliases in _PACK_LANGUAGE_ALIASES.items():
        for alias in aliases:
            try:
                if callable(get_language):
                    if get_language(alias) is not None:
                        found.add(lang)
                        break
                elif callable(get_parser):
                    if get_parser(alias) is not None:
                        found.add(lang)
                        break
            except Exception:
                continue
    return found


def detect_treesitter_languages() -> TreeSitterStatus:
    """Safely detect ``tree_sitter`` (>= 0.22) and installed grammar packages."""

    runtime_ok = _runtime_version_ok()
    pack_avail = _module_available("tree_sitter_language_pack")
    legacy_avail = _module_available("tree_sitter_languages")

    installed: set[str] = set()
    if runtime_ok:
        for lang, pkg_name in TREESITTER_PACKAGE_MAP.items():
            if _module_available(pkg_name):
                installed.add(lang)

        ts_mod = _load_runtime_module()
        if pack_avail:
            installed.update(_probe_pack_languages("tree_sitter_language_pack", ts_mod))
        if legacy_avail:
            installed.update(_probe_pack_languages("tree_sitter_languages", ts_mod))

    installed_tuple = tuple(sorted(installed))
    missing_tuple = tuple(
        sorted(lang for lang in TREESITTER_PACKAGE_MAP if lang not in installed)
    )
    return TreeSitterStatus(
        runtime_available=runtime_ok,
        installed_languages=installed_tuple,
        missing_languages=missing_tuple,
        language_pack_available=pack_avail,
        legacy_languages_available=legacy_avail,
    )


def _normalize_lang_and_variant(lang_or_path: str) -> tuple[str, str]:
    raw = lang_or_path.strip().lower()
    if not raw:
        return "unknown", ""
    if raw == "tsx":
        return "typescript", "tsx"
    if raw in TREESITTER_PACKAGE_MAP or raw in {"luau", "powershell"}:
        return raw, ""
    if raw in _LANG_ALIASES:
        return _LANG_ALIASES[raw], ("tsx" if raw == "tsx" else "")
    suffix = PurePosixPath(raw.replace("\\", "/")).suffix
    return _EXT_MAP.get(suffix, ("unknown", ""))


def _build_parser_from_language(ts_mod: Any, language_obj: Any) -> Any | None:
    parser_cls = getattr(ts_mod, "Parser", None)
    if parser_cls is None or language_obj is None:
        return None
    try:
        parser = parser_cls(language_obj)
        if callable(getattr(parser, "parse", None)):
            return parser
    except TypeError:
        pass
    except Exception:
        return None
    try:
        parser = parser_cls()
        if hasattr(parser, "language"):
            parser.language = language_obj
        elif callable(getattr(parser, "set_language", None)):
            parser.set_language(language_obj)
        else:
            return None
        if callable(getattr(parser, "parse", None)):
            return parser
    except Exception:
        return None
    return None


def _wrap_language(ts_mod: Any, raw_lang: Any) -> Any | None:
    if raw_lang is None:
        return None
    lang_cls = getattr(ts_mod, "Language", None)
    if lang_cls is None:
        return None
    if isinstance(lang_cls, type) and isinstance(raw_lang, lang_cls):
        return raw_lang
    try:
        return lang_cls(raw_lang)
    except Exception:
        return None


def _load_language_from_package(lang: str, ts_mod: Any, *, variant: str = "") -> Any | None:
    pkg_name = TREESITTER_PACKAGE_MAP.get(lang)
    if not pkg_name or not _module_available(pkg_name):
        return None
    try:
        pkg = importlib.import_module(pkg_name)
    except Exception:
        return None

    if lang == "typescript":
        candidates = (
            ("language_tsx", "language_typescript", "language")
            if variant == "tsx"
            else ("language_typescript", "language", "language_tsx")
        )
    elif lang == "php":
        candidates = ("language_php", "language", "language_php_only")
    else:
        candidates = ("language", f"language_{lang}")

    for attr in candidates:
        fn = getattr(pkg, attr, None)
        if callable(fn):
            try:
                raw_lang = fn()
            except Exception:
                continue
            wrapped = _wrap_language(ts_mod, raw_lang)
            parser = _build_parser_from_language(ts_mod, wrapped)
            if parser is not None:
                return parser
    return None


def _load_from_pack(
    pack_name: str,
    lang: str,
    ts_mod: Any | None,
    *,
    variant: str = "",
) -> Any | None:
    if not _module_available(pack_name):
        return None
    try:
        pack = importlib.import_module(pack_name)
    except Exception:
        return None

    aliases = list(_PACK_LANGUAGE_ALIASES.get(lang, (lang,)))
    if variant and variant not in aliases:
        aliases.insert(0, variant)

    get_parser = getattr(pack, "get_parser", None)
    if callable(get_parser):
        for alias in aliases:
            try:
                parser = get_parser(alias)
                if parser is not None and callable(getattr(parser, "parse", None)):
                    return parser
            except Exception:
                continue

    get_language = getattr(pack, "get_language", None)
    if callable(get_language) and ts_mod is not None:
        for alias in aliases:
            try:
                lang_obj = get_language(alias)
                if lang_obj is None:
                    continue
                if callable(getattr(lang_obj, "parse", None)):
                    return lang_obj
                wrapped = _wrap_language(ts_mod, lang_obj) or lang_obj
                parser = _build_parser_from_language(ts_mod, wrapped)
                if parser is not None:
                    return parser
            except Exception:
                continue
    return None


def _coerce_loader_result(obj: Any) -> Any | None:
    if obj is None:
        return None
    if callable(getattr(obj, "parse", None)):
        return obj
    ts_mod = _load_runtime_module()
    if ts_mod is None:
        return None
    wrapped = _wrap_language(ts_mod, obj) or obj
    return _build_parser_from_language(ts_mod, wrapped)


def _resolve_parser(
    lang: str,
    *,
    variant: str = "",
    loader: TreeSitterLoaderProtocol | Callable[[str], Any] | None = None,
) -> tuple[Any, str] | None:
    if loader is not None:
        try:
            if callable(loader):
                obj = loader(lang)
            elif callable(getattr(loader, "get_parser", None)):
                obj = loader.get_parser(lang)
            elif callable(getattr(loader, "load_parser", None)):
                obj = loader.load_parser(lang)
            elif callable(getattr(loader, "get_language", None)):
                obj = loader.get_language(lang)
            else:
                obj = None
        except Exception:
            return None
        parser = _coerce_loader_result(obj)
        return (parser, "custom-loader") if parser is not None else None

    ts_mod = _load_runtime_module()
    if ts_mod is not None:
        pkg_parser = _load_language_from_package(lang, ts_mod, variant=variant)
        if pkg_parser is not None:
            return pkg_parser, TREESITTER_PACKAGE_MAP[lang]

    for pack_name in ("tree_sitter_language_pack", "tree_sitter_languages"):
        pack_parser = _load_from_pack(pack_name, lang, ts_mod, variant=variant)
        if pack_parser is not None:
            return pack_parser, pack_name
    return None


# -- Safe CST Node Accessors & Iterative Bounded Walker ------------------


def _node_type(node: Any) -> str:
    return str(getattr(node, "type", "") or "")


def _node_children(node: Any) -> Sequence[Any]:
    children = getattr(node, "children", None) or ()
    fields = getattr(node, "fields", None)
    if not isinstance(fields, dict) or not fields:
        return children
    seen = {id(c) for c in children}
    extra = [v for v in fields.values() if v is not None and id(v) not in seen]
    return (*children, *extra) if extra else children


def _node_is_named(node: Any) -> bool:
    return bool(getattr(node, "is_named", True))


def _node_is_error_or_missing(node: Any) -> bool:
    return (
        _node_type(node) == "ERROR"
        or bool(getattr(node, "is_error", False))
        or bool(getattr(node, "is_missing", False))
    )


def _node_line(node: Any) -> int:
    start_point = getattr(node, "start_point", None)
    if isinstance(start_point, (tuple, list)) and len(start_point) >= 1:
        row = start_point[0]
        if isinstance(row, int) and row >= 0:
            return row + 1
    line = getattr(node, "line", None)
    if isinstance(line, int) and line > 0:
        return line
    return 1


def _node_text(node: Any, source_bytes: bytes) -> str:
    raw = getattr(node, "text", None)
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        return raw
    start_b = getattr(node, "start_byte", None)
    end_b = getattr(node, "end_byte", None)
    if (
        isinstance(start_b, int)
        and isinstance(end_b, int)
        and 0 <= start_b <= end_b <= len(source_bytes)
    ):
        return source_bytes[start_b:end_b].decode("utf-8", errors="replace")
    return ""


def _node_field(node: Any, field_name: str) -> Any | None:
    getter = getattr(node, "child_by_field_name", None)
    if callable(getter):
        found = getter(field_name)
        if found is not None:
            return found
    fields = getattr(node, "fields", None)
    if isinstance(fields, dict):
        return fields.get(field_name)
    return None


def _first_child_of_type(node: Any, types: tuple[str, ...] | frozenset[str]) -> Any | None:
    for child in _node_children(node):
        if _node_type(child) in types:
            return child
    return None


def _extract_name(node: Any, source_bytes: bytes, *, field: str = "name") -> str:
    target = _node_field(node, field)
    if target is None:
        target = _first_child_of_type(node, _IDENT_NODE_TYPES)
    if target is None:
        return ""
    return _node_text(target, source_bytes).strip()


def _format_signature(params_node: Any | None, source_bytes: bytes) -> str:
    if params_node is None:
        return ""
    raw = " ".join(_node_text(params_node, source_bytes).split()).strip()
    if not raw:
        return ""
    if not raw.startswith("("):
        raw = f"({raw})"
    return raw


def _strip_quotes(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and ((s[0] == s[-1] and s[0] in {"'", '"', "`"}) or (s[0] == "<" and s[-1] == ">")):
        return s[1:-1]
    return s


def _has_child_keyword(node: Any, source_bytes: bytes, keywords: set[str]) -> bool:
    for child in _node_children(node):
        if _node_text(child, source_bytes).strip() in keywords:
            return True
    return False


def _visibility_flag(node: Any, source_bytes: bytes) -> bool | None:
    for child in _node_children(node):
        ctype = _node_type(child)
        txt = _node_text(child, source_bytes).strip()
        if ctype in {"visibility_modifier", "modifiers", "modifier", "accessibility"}:
            words = set(txt.split())
            if "pub" in words or txt.startswith("pub(") or "public" in words:
                return True
            if "private" in words or "protected" in words:
                return False
        elif txt == "public":
            return True
        elif txt in {"private", "protected"}:
            return False
    return None


def iter_cst_nodes(
    root: CSTNodeProtocol,
    *,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Iterator[tuple[CSTNodeProtocol, int]]:
    """Iteratively traverse ``root`` in pre-order DFS enforcing node and depth budgets."""

    if max_nodes <= 0:
        raise TreeSitterLimitError(f"Tree-sitter node budget must be positive (got {max_nodes})")
    if max_depth <= 0:
        raise TreeSitterLimitError(f"Tree-sitter depth budget must be positive (got {max_depth})")

    visited = 0
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise TreeSitterLimitError(
                f"Tree-sitter CST exceeded maximum depth {max_depth} (at depth {depth})"
            )
        visited += 1
        if visited > max_nodes:
            raise TreeSitterLimitError(
                f"Tree-sitter CST exceeded maximum node count {max_nodes}"
            )
        yield node, depth
        children = _node_children(node)
        if children:
            for child in reversed(children):
                stack.append((child, depth + 1))


# -- CST Semantic Extractor ----------------------------------------------


class _CSTExtractor:
    """Deterministic CST visitor extracting symbols, imports, security, and quality findings."""

    def __init__(self, lang: str, source_bytes: bytes, lines: list[str]) -> None:
        self.lang = lang
        self.source_bytes = source_bytes
        self.lines = lines
        self.symbols: list[ParsedSymbol] = []
        self.apis: list[dict[str, object]] = []
        self.imports: list[ParsedImport] = []
        self.sec_hits: list[dict[str, object]] = []
        self.exc_hits: list[ExceptionHandlerFinding] = []
        self.weak_asserts: list[WeakAssertionFinding] = []
        self.comment_spans: list[tuple[int, int]] = []
        self._seen_symbols: set[tuple[str, str, int]] = set()
        self._seen_imports: set[tuple[str, int, str]] = set()
        self._seen_sec: set[tuple[str, str, int]] = set()
        self._seen_exc: set[tuple[str, int]] = set()
        self._seen_weak: set[tuple[int, str]] = set()

    def line_snippet(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()[:120]
        return ""

    def add_symbol(
        self,
        name: str,
        kind: str,
        line: int,
        *,
        signature: str = "",
        exported: bool | None = None,
        parent: str | None = None,
    ) -> None:
        cleaned = name.strip()
        if not cleaned or cleaned in {"if", "for", "while", "switch", "catch", "else"}:
            return
        key = (cleaned, kind, line)
        if key in self._seen_symbols:
            return
        self._seen_symbols.add(key)
        sym = ParsedSymbol(
            name=cleaned,
            kind=kind,
            line=line,
            signature=signature,
            exported=exported,
            parent=parent,
        )
        self.symbols.append(sym)
        if exported is not False and kind in {
            "function",
            "async_function",
            "method",
            "class",
            "struct",
            "interface",
            "trait",
            "procedure",
        }:
            self.apis.append(
                {
                    "name": f"{parent}.{cleaned}"
                    if parent and kind in {"method", "function", "async_function"}
                    else cleaned,
                    "kind": kind,
                    "line": line,
                    "signature": signature,
                    "exported": exported,
                }
            )

    def add_import(self, module: str, line: int, kind: str = "import") -> None:
        cleaned = _strip_quotes(module)
        if not cleaned:
            return
        key = (cleaned, line, kind)
        if key not in self._seen_imports:
            self._seen_imports.add(key)
            self.imports.append(ParsedImport(module=cleaned, line=line, kind=kind))

    def add_security_hit(self, kind: str, name: str, line: int) -> None:
        key = (kind, name, line)
        if key not in self._seen_sec:
            self._seen_sec.add(key)
            self.sec_hits.append({"kind": kind, "name": name, "line": line})

    def add_exception_handler(self, kind: str, line: int, detail: str) -> None:
        key = (kind, line)
        if key not in self._seen_exc:
            self._seen_exc.add(key)
            self.exc_hits.append(ExceptionHandlerFinding(kind=kind, line=line, detail=detail))

    def add_weak_assertion(self, line: int, snippet: str, detail: str) -> None:
        key = (line, detail)
        if key not in self._seen_weak:
            self._seen_weak.add(key)
            self.weak_asserts.append(
                WeakAssertionFinding(line=line, snippet=snippet[:120], detail=detail)
            )

    def inspect_symbol(
        self,
        node: Any,
        ntype: str,
        parent: str | None,
        export_ctx: bool | None,
    ) -> tuple[str | None, bool | None]:
        """Extract symbols from ``node`` and return ``(child_parent, child_export_ctx)``."""

        line = _node_line(node)
        src = self.source_bytes

        if ntype in {"export_statement"}:
            return parent, True
        if ntype in {"decorated_definition", "lexical_declaration", "variable_declaration"}:
            return parent, export_ctx

        # Scope-creating type/module containers
        if ntype in {
            "class_declaration",
            "class_definition",
            "class_specifier",
            "class",
            "interface_declaration",
            "struct_declaration",
            "struct_specifier",
            "struct_item",
            "enum_declaration",
            "enum_specifier",
            "enum_item",
            "record_declaration",
            "trait_item",
            "trait_declaration",
            "module",
            "mod_item",
            "namespace_declaration",
        }:
            if ntype in {"struct_specifier", "class_specifier", "enum_specifier"}:
                if _node_field(node, "body") is None and _first_child_of_type(
                    node, ("field_declaration_list", "enumerator_list")
                ) is None:
                    return parent, None
            name = _extract_name(node, src)
            if not name:
                return parent, None
            kind = "class"
            for candidate in ("interface", "struct", "enum", "trait", "module", "namespace", "record"):
                if candidate in ntype:
                    kind = candidate if candidate != "mod" else "mod"
                    break
            if ntype == "mod_item":
                kind = "mod"
            exported = export_ctx
            if exported is None:
                if self.lang == "python":
                    exported = not name.startswith("_")
                elif self.lang == "rust":
                    exported = _visibility_flag(node, src) is True
                else:
                    exported = _visibility_flag(node, src)
            self.add_symbol(name, kind, line, exported=exported, parent=parent)
            return name, None

        if ntype == "impl_item":
            type_node = _node_field(node, "type") or _first_child_of_type(node, ("type_identifier", "generic_type"))
            impl_name = _node_text(type_node, src).strip() if type_node is not None else ""
            return (impl_name or parent), None

        # Go type_spec inside type_declaration
        if self.lang == "go" and ntype == "type_spec":
            name = _extract_name(node, src)
            if name:
                type_node = _node_field(node, "type")
                t_type = _node_type(type_node) if type_node is not None else ""
                kind = "struct" if "struct" in t_type else ("interface" if "interface" in t_type else "type")
                self.add_symbol(name, kind, line, exported=name[:1].isupper(), parent=parent)
            return parent, None

        # TypeScript / Rust / Luau type declarations
        if ntype in {"type_alias_declaration", "type_item", "type_declaration"}:
            if self.lang == "go" and ntype == "type_declaration":
                return parent, None
            name = _extract_name(node, src)
            if name:
                exported = export_ctx if export_ctx is not None else (
                    True if self.lang == "rust" and _visibility_flag(node, src) is True else None
                )
                self.add_symbol(name, "type", line, exported=exported, parent=parent)
            return parent, None

        # Functions & Methods
        if ntype in {
            "function_declaration",
            "generator_function_declaration",
            "function_definition",
            "function_signature",
            "method_definition",
            "method_declaration",
            "constructor_declaration",
            "function_item",
            "function_signature_item",
            "local_function_declaration",
            "method",
            "singleton_method",
        }:
            name = ""
            sig = ""
            if self.lang in {"c", "cpp"} and ntype == "function_definition":
                name, sig = self._extract_c_function_name_and_sig(node)
            else:
                name = _extract_name(node, src)
                params = _node_field(node, "parameters") or _first_child_of_type(node, _PARAM_NODE_TYPES)
                sig = _format_signature(params, src)
            if not name:
                return parent, None

            is_method = bool(parent) or ntype in {"method_definition", "method_declaration", "constructor_declaration"}
            if self.lang in {"lua", "luau"} and (":" in name or "." in name):
                is_method = True
            if self.lang == "ruby" and ntype == "singleton_method":
                obj = _node_field(node, "object")
                if obj is not None:
                    name = f"{_node_text(obj, src).strip()}.{name}"
            kind = "method" if is_method else "function"

            exported = export_ctx
            if exported is None:
                if self.lang == "python":
                    exported = not name.startswith("_")
                elif self.lang == "go":
                    exported = name[:1].isupper()
                elif self.lang == "rust":
                    exported = _visibility_flag(node, src) is True
                elif self.lang in {"lua", "luau"}:
                    exported = ntype != "local_function_declaration"
                else:
                    exported = _visibility_flag(node, src)

            self.add_symbol(name, kind, line, signature=sig, exported=exported, parent=parent)
            return None, None

        # JS/TS arrow or function expressions assigned to named variables: const foo = (x) => ...
        if self.lang in {"javascript", "typescript"} and ntype == "variable_declarator":
            val = _node_field(node, "value")
            if val is not None and _node_type(val) in {"arrow_function", "function_expression", "function"}:
                name = _extract_name(node, src)
                if name:
                    params = _node_field(val, "parameters") or _first_child_of_type(val, _PARAM_NODE_TYPES)
                    self.add_symbol(
                        name,
                        "function",
                        line,
                        signature=_format_signature(params, src),
                        exported=export_ctx,
                        parent=parent,
                    )
            return parent, None

        # SQL DDL declarations
        if self.lang == "sql" and ntype in {
            "create_table",
            "create_view",
            "create_index",
            "create_function",
            "create_procedure",
        }:
            obj = _node_field(node, "name") or _first_child_of_type(
                node, ("object_reference", "identifier", "word", "string")
            )
            name = _strip_quotes(_node_text(obj, src)) if obj is not None else ""
            if name:
                self.add_symbol(name, ntype.removeprefix("create_"), line, parent=parent)
            return parent, None

        return parent, None

    def _extract_c_function_name_and_sig(self, fn_node: Any) -> tuple[str, str]:
        decl = _node_field(fn_node, "declarator")
        if decl is None:
            decl = _first_child_of_type(
                fn_node,
                ("function_declarator", "pointer_declarator", "reference_declarator"),
            )
        cur = decl
        for _ in range(8):
            if cur is None:
                break
            ctype = _node_type(cur)
            if ctype == "function_declarator":
                name_node = _node_field(cur, "declarator") or _first_child_of_type(
                    cur, ("identifier", "field_identifier", "qualified_identifier")
                )
                params_node = _node_field(cur, "parameters") or _first_child_of_type(cur, ("parameter_list",))
                name = _node_text(name_node, self.source_bytes).strip() if name_node is not None else ""
                return name, _format_signature(params_node, self.source_bytes)
            cur = _node_field(cur, "declarator") or _first_child_of_type(
                cur, ("function_declarator", "pointer_declarator", "reference_declarator")
            )
        return _extract_name(fn_node, self.source_bytes), ""

    def inspect_import(self, node: Any, ntype: str) -> None:
        line = _node_line(node)
        src = self.source_bytes

        if self.lang == "python":
            if ntype == "import_statement":
                for child in _node_children(node):
                    ctype = _node_type(child)
                    if ctype == "dotted_name":
                        self.add_import(_node_text(child, src), line, "import")
                    elif ctype == "aliased_import":
                        name_n = _node_field(child, "name") or _first_child_of_type(child, ("dotted_name",))
                        if name_n is not None:
                            self.add_import(_node_text(name_n, src), line, "import")
            elif ntype == "import_from_statement":
                mod = _node_field(node, "module_name") or _first_child_of_type(
                    node, ("dotted_name", "relative_import")
                )
                if mod is not None:
                    self.add_import(_node_text(mod, src), line, "import")
            return

        if self.lang in {"javascript", "typescript"}:
            if ntype == "import_statement":
                src_node = _node_field(node, "source") or _first_child_of_type(node, ("string", "string_literal"))
                if src_node is not None:
                    self.add_import(_node_text(src_node, src), line, "import")
            elif ntype == "call_expression":
                fn = _node_field(node, "function")
                if fn is not None and _node_text(fn, src).strip() == "require":
                    arg0 = self._first_call_arg(node)
                    if arg0 is not None and _node_type(arg0) in _STRING_LEAF_TYPES:
                        self.add_import(_node_text(arg0, src), line, "require")
            return

        if self.lang == "go" and ntype == "import_spec":
            path_node = _node_field(node, "path") or _first_child_of_type(
                node, ("interpreted_string_literal", "raw_string_literal", "string")
            )
            if path_node is not None:
                self.add_import(_node_text(path_node, src), line, "import")
            return

        if self.lang == "rust" and ntype == "use_declaration":
            arg = _node_field(node, "argument")
            if arg is not None:
                self.add_import(_node_text(arg, src).strip(), line, "use")
            else:
                txt = _node_text(node, src).strip().removeprefix("pub").strip()
                if txt.startswith("use "):
                    txt = txt[4:].rstrip(";").strip()
                    self.add_import(txt, line, "use")
            return

        if self.lang == "java" and ntype == "import_declaration":
            txt = _node_text(node, src).strip()
            if txt.startswith("import "):
                txt = txt[7:].strip()
                if txt.startswith("static "):
                    txt = txt[7:].strip()
                self.add_import(txt.rstrip(";").strip(), line, "import")
            else:
                name_n = _first_child_of_type(node, ("scoped_identifier", "identifier"))
                if name_n is not None:
                    self.add_import(_node_text(name_n, src), line, "import")
            return

        if self.lang in {"c", "cpp"} and ntype == "preproc_include":
            path_node = _node_field(node, "path") or _first_child_of_type(
                node, ("string_literal", "system_lib_string")
            )
            if path_node is not None:
                self.add_import(_node_text(path_node, src), line, "include")
            return

        if self.lang == "csharp" and ntype == "using_directive":
            name_n = _node_field(node, "name") or _first_child_of_type(
                node, ("qualified_name", "identifier")
            )
            if name_n is not None:
                self.add_import(_node_text(name_n, src), line, "using")
            return

        if self.lang == "ruby" and ntype == "call":
            meth = _node_field(node, "method") or _first_child_of_type(node, ("identifier",))
            mname = _node_text(meth, src).strip() if meth is not None else ""
            if mname in {"require", "require_relative"}:
                arg0 = self._first_call_arg(node)
                if arg0 is not None:
                    self.add_import(_node_text(arg0, src), line, mname)
            return

        if self.lang == "php":
            if ntype == "namespace_use_declaration":
                clause = _first_child_of_type(node, ("namespace_use_clause", "qualified_name", "name"))
                if clause is not None:
                    self.add_import(_node_text(clause, src), line, "use")
            elif ntype in {
                "require_expression",
                "require_once_expression",
                "include_expression",
                "include_once_expression",
            }:
                str_n = _first_child_of_type(node, ("string", "encapsed_string"))
                if str_n is not None:
                    self.add_import(_node_text(str_n, src), line, ntype.split("_", 1)[0])
            return

        if self.lang in {"lua", "luau"} and ntype in {"function_call", "call", "call_expression"}:
            name_n = (
                _node_field(node, "name")
                or _node_field(node, "function")
                or _first_child_of_type(node, ("identifier",))
            )
            if name_n is not None and _node_text(name_n, src).strip() == "require":
                arg0 = self._first_call_arg(node)
                if arg0 is not None:
                    self.add_import(_node_text(arg0, src), line, "require")
            return

        if self.lang == "bash" and ntype == "command":
            cmd_n = _node_field(node, "name") or _first_child_of_type(node, ("command_name", "word"))
            if cmd_n is not None and _node_text(cmd_n, src).strip() in {"source", "."}:
                for child in _node_children(node):
                    if child is cmd_n:
                        continue
                    if _node_type(child) in {"word", "string", "raw_string"}:
                        self.add_import(_node_text(child, src), line, "source")
                        break

    def _first_call_arg(self, call_node: Any) -> Any | None:
        args_node = _node_field(call_node, "arguments") or _first_child_of_type(
            call_node, ("arguments", "argument_list")
        )
        if args_node is None:
            return None
        for child in _node_children(args_node):
            if _node_is_named(child) and _node_type(child) not in {"(", ")", ","}:
                return child
        return None

    def _call_args_list(self, call_node: Any) -> list[Any]:
        args_node = _node_field(call_node, "arguments") or _first_child_of_type(
            call_node, ("arguments", "argument_list")
        )
        if args_node is None:
            return []
        return [
            child
            for child in _node_children(args_node)
            if _node_is_named(child) and _node_type(child) not in {"(", ")", ","}
        ]

    def inspect_exception_handler(self, node: Any, ntype: str) -> None:
        line = _node_line(node)
        src = self.source_bytes

        if ntype == "catch_clause":
            body = _node_field(node, "body") or _first_child_of_type(node, _BLOCK_NODE_TYPES)
            if body is None:
                return
            meaningful = [
                child
                for child in _node_children(body)
                if _node_is_named(child) and _node_type(child) not in _COMMENT_NODE_TYPES
            ]
            if not meaningful:
                self.add_exception_handler(
                    "empty_catch",
                    line,
                    f"Empty catch handler at line {line} silently swallows exceptions.",
                )
            return

        if ntype == "except_clause" and self.lang == "python":
            body = _node_field(node, "body") or _first_child_of_type(node, ("block",))
            if body is None:
                return
            body_nodes = [
                child
                for child in _node_children(body)
                if _node_is_named(child) and _node_type(child) not in _COMMENT_NODE_TYPES
            ]
            if not body_nodes or all(self._is_py_noop_node(ch) for ch in body_nodes):
                exc_val = _node_field(node, "value")
                if exc_val is None:
                    # Check if a type node exists as a child before the block
                    for ch in _node_children(node):
                        if ch is body:
                            continue
                        if _node_is_named(ch) and _node_type(ch) not in {"except", ":"}:
                            exc_val = ch
                            break
                if exc_val is None:
                    self.add_exception_handler(
                        "bare_silent_except",
                        line,
                        "bare 'except:' silently discards all exceptions",
                    )
                else:
                    exc_name = _node_text(exc_val, src).strip()
                    if exc_name in {"Exception", "BaseException"}:
                        self.add_exception_handler(
                            "broad_silent_except",
                            line,
                            f"broad 'except {exc_name}:' silently discards errors without handling",
                        )

        if ntype == "rescue" and self.lang == "ruby":
            body = _node_field(node, "body") or _first_child_of_type(node, ("then", "body_statement"))
            if body is not None:
                meaningful = [
                    ch
                    for ch in _node_children(body)
                    if _node_is_named(ch) and _node_type(ch) not in _COMMENT_NODE_TYPES
                ]
                if not meaningful:
                    self.add_exception_handler(
                        "empty_rescue",
                        line,
                        f"Empty rescue handler at line {line} silently swallows exceptions.",
                    )

    def _is_py_noop_node(self, node: Any) -> bool:
        nt = _node_type(node)
        if nt in _NOOP_PY_NODE_TYPES:
            return True
        if nt == "expression_statement":
            children = [ch for ch in _node_children(node) if _node_is_named(ch)]
            if len(children) == 1 and _node_type(children[0]) in {"string", "ellipsis", "none"}:
                return True
        return False

    def inspect_security_and_assertions(self, node: Any, ntype: str) -> None:
        line = _node_line(node)
        src = self.source_bytes

        if self.lang == "rust" and ntype == "unsafe_block":
            self.add_security_hit("unsafe_block", "unsafe {}", line)
            return

        if ntype in {"jsx_attribute"} and self.lang in {"javascript", "typescript"}:
            attr_text = _node_text(node, src).strip()
            if attr_text.startswith("dangerouslySetInnerHTML"):
                self.add_security_hit("dom_injection_sink", "dangerouslySetInnerHTML", line)
            return

        if ntype in {"assignment_expression", "augmented_assignment_expression"} and self.lang in {
            "javascript",
            "typescript",
        }:
            left = _node_field(node, "left")
            if left is not None:
                left_txt = _node_text(left, src).strip()
                if left_txt.endswith(".innerHTML") or left_txt == "innerHTML":
                    self.add_security_hit("dom_injection_sink", "innerHTML", line)
                elif left_txt.endswith(".outerHTML") or left_txt == "outerHTML":
                    self.add_security_hit("dom_injection_sink", "outerHTML", line)
            return

        if ntype == "new_expression" and self.lang in {"javascript", "typescript"}:
            ctor = _node_field(node, "constructor") or _first_child_of_type(node, ("identifier",))
            if ctor is not None and _node_text(ctor, src).strip() == "Function":
                self.add_security_hit("dynamic_eval", "new Function", line)
            return

        if self.lang == "bash" and ntype == "command":
            cmd_n = _node_field(node, "name") or _first_child_of_type(node, ("command_name", "word"))
            if cmd_n is not None and _node_text(cmd_n, src).strip() == "eval":
                self.add_security_hit("dynamic_eval", "eval", line)
            return

        if self.lang == "sql" and _node_text(node, src).strip().lower() == "xp_cmdshell":
            self.add_security_hit("process_exec", "xp_cmdshell", line)
            return

        if self.lang == "python":
            if ntype == "assert_statement":
                exprs = [
                    ch
                    for ch in _node_children(node)
                    if _node_is_named(ch) and _node_type(ch) not in {"assert", ","}
                ]
                if exprs:
                    test_n = exprs[0]
                    t_type = _node_type(test_n)
                    t_txt = _node_text(test_n, src).strip()
                    if t_type == "true" or t_txt in {"True", "1"}:
                        self.add_weak_assertion(
                            line,
                            self.line_snippet(line) or f"assert {t_txt}",
                            f"assert {t_txt} is always true",
                        )
                    elif t_type == "comparison_operator":
                        parts = [
                            _node_text(ch, src).strip()
                            for ch in _node_children(test_n)
                            if _node_is_named(ch)
                        ]
                        if len(parts) == 2 and parts[0] and parts[0] == parts[1]:
                            self.add_weak_assertion(
                                line,
                                self.line_snippet(line) or t_txt,
                                "assertion compares identical expressions",
                            )
                return

            if ntype == "function_definition":
                fn_name = _extract_name(node, src)
                if fn_name.startswith("test_"):
                    body = _node_field(node, "body") or _first_child_of_type(node, ("block",))
                    if body is not None:
                        body_nodes = [
                            ch
                            for ch in _node_children(body)
                            if _node_is_named(ch) and _node_type(ch) not in _COMMENT_NODE_TYPES
                        ]
                        if body_nodes and all(self._is_py_noop_node(ch) for ch in body_nodes):
                            self.add_weak_assertion(
                                line,
                                self.line_snippet(line) or f"def {fn_name}()",
                                f"test function '{fn_name}' has no assertions or behavior",
                            )

        # Call expressions across all languages
        if ntype in {"call_expression", "call", "function_call", "function_call_expression", "eval_intrinsic"}:
            self._inspect_call_node(node, ntype, line)

    def _inspect_call_node(self, node: Any, ntype: str, line: int) -> None:
        src = self.source_bytes
        if ntype == "eval_intrinsic" and self.lang == "php":
            self.add_security_hit("process_or_eval", "eval", line)
            return

        fn_node = (
            _node_field(node, "function")
            or _node_field(node, "name")
            or _first_child_of_type(node, ("identifier", "member_expression", "attribute", "selector_expression"))
        )
        if fn_node is None:
            return
        fn_type = _node_type(fn_node)
        fn_text = _node_text(fn_node, src).strip()
        args = self._call_args_list(node)

        # Weak assertions in calls
        if self.lang in {"javascript", "typescript"}:
            if fn_type == "member_expression":
                prop = _node_field(fn_node, "property")
                obj = _node_field(fn_node, "object")
                prop_name = _node_text(prop, src).strip() if prop is not None else ""
                if (
                    prop_name in {"toBe", "toEqual", "toStrictEqual"}
                    and obj is not None
                    and _node_type(obj) == "call_expression"
                ):
                    inner_fn = _node_field(obj, "function")
                    if inner_fn is not None and _node_text(inner_fn, src).strip() == "expect":
                        expect_args = self._call_args_list(obj)
                        if len(expect_args) == 1 and len(args) == 1:
                            left_t = _node_text(expect_args[0], src).strip()
                            right_t = _node_text(args[0], src).strip()
                            if left_t and left_t == right_t:
                                self.add_weak_assertion(
                                    line,
                                    self.line_snippet(line) or _node_text(node, src).strip(),
                                    f"Tautological constant assertion `{left_t} == {right_t}`.",
                                )
        elif fn_text in {"assertTrue", "Assert.True", "assert"} and len(args) == 1:
            arg_txt = _node_text(args[0], src).strip().lower()
            if arg_txt == "true":
                self.add_weak_assertion(
                    line,
                    self.line_snippet(line) or fn_text,
                    "Tautological constant assertion comparing true unconditionally.",
                )

        # Security sinks
        if self.lang in {"javascript", "typescript"}:
            if fn_type == "identifier" and fn_text == "eval":
                self.add_security_hit("dynamic_eval", "eval", line)
            elif fn_text in {"execSync", "spawnSync", "child_process.exec", "child_process.execSync"}:
                self.add_security_hit("process_exec", fn_text, line)
            elif fn_text == "dangerouslySetInnerHTML":
                self.add_security_hit("dom_injection_sink", "dangerouslySetInnerHTML", line)

        elif self.lang == "python":
            if (fn_type == "identifier" and fn_text in {"eval", "exec"}) or fn_text in {
                "builtins.eval",
                "builtins.exec",
            }:
                self.add_security_hit("dynamic_eval", fn_text.split(".")[-1], line)
            elif fn_text in {"os.system", "os.popen"}:
                self.add_security_hit("process_exec", fn_text, line)
            elif fn_text in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
            }:
                if self._has_py_kwarg_true(node, "shell"):
                    self.add_security_hit("process_exec", f"{fn_text} (shell=True)", line)
            elif fn_text in {
                "pickle.load",
                "pickle.loads",
                "cPickle.load",
                "cPickle.loads",
                "dill.load",
                "dill.loads",
                "marshal.load",
                "marshal.loads",
            }:
                self.add_security_hit("unsafe_deserialization", fn_text, line)
            elif fn_text == "yaml.load" and not self._has_safe_yaml_loader(args, node):
                self.add_security_hit("unsafe_deserialization", "yaml.load", line)

        elif self.lang == "go":
            if fn_text == "exec.Command":
                self.add_security_hit("process_exec", "exec.Command", line)

        elif self.lang == "php":
            if fn_text in {"eval", "shell_exec", "exec", "system", "passthru"}:
                self.add_security_hit("process_or_eval", fn_text, line)

        elif self.lang in {"lua", "luau"}:
            if fn_text in {"loadstring", "setfenv", "getfenv"}:
                self.add_security_hit("dynamic_eval", fn_text, line)

    def _has_py_kwarg_true(self, call_node: Any, kw_name: str) -> bool:
        for arg in self._call_args_list(call_node):
            if _node_type(arg) != "keyword_argument":
                continue
            name_n = _node_field(arg, "name") or _first_child_of_type(arg, ("identifier",))
            val_n = _node_field(arg, "value")
            if (
                name_n is not None
                and _node_text(name_n, self.source_bytes).strip() == kw_name
                and val_n is not None
                and (_node_type(val_n) == "true" or _node_text(val_n, self.source_bytes).strip() == "True")
            ):
                return True
        return False

    def _has_safe_yaml_loader(self, args: list[Any], call_node: Any) -> bool:
        for arg in args:
            txt = _node_text(arg, self.source_bytes).strip()
            if "SafeLoader" in txt or "CSafeLoader" in txt:
                return True
        return False


def _mask_comment_spans(text: str, source_bytes: bytes, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    buf = bytearray(source_bytes)
    n = len(buf)
    changed = False
    for start, end in spans:
        if 0 <= start < end <= n:
            for idx in range(start, end):
                if buf[idx] != 10:  # preserve '\n'
                    buf[idx] = 32
            changed = True
    if not changed:
        return text
    return buf.decode("utf-8", errors="replace")


def analyze_with_treesitter(
    lang: str,
    text: str,
    *,
    code_only: str = "",
    loader: TreeSitterLoaderProtocol | Callable[[str], Any] | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_lines: int = DEFAULT_MAX_LINES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, object] | None:
    """Parse ``text`` via optional Tree-sitter bindings or pluggable ``loader``.

    Returns ``None`` cleanly whenever runtime bindings/grammars are absent,
    byte/line/node/depth budgets are exceeded, parsing fails, or the resulting
    CST contains syntax errors so callers fall back seamlessly.
    """

    norm_lang, variant = _normalize_lang_and_variant(lang)
    if norm_lang == "unknown":
        return None
    if max_bytes <= 0 or max_lines <= 0 or max_nodes <= 0 or max_depth <= 0:
        return None
    if text.count("\n") + 1 > max_lines:
        return None
    source_bytes = text.encode("utf-8", errors="replace")
    if len(source_bytes) > max_bytes:
        return None

    resolved = _resolve_parser(norm_lang, variant=variant, loader=loader)
    if resolved is None:
        return None
    parser, source_label = resolved

    try:
        tree = parser.parse(source_bytes)
    except Exception:
        return None
    if tree is None:
        return None
    root = getattr(tree, "root_node", None)
    if root is None:
        return None
    if bool(getattr(root, "has_error", False)) or _node_is_error_or_missing(root):
        return None

    lines = text.splitlines()
    extractor = _CSTExtractor(norm_lang, source_bytes, lines)

    node_count = 0
    max_depth_seen = 0
    stack: list[tuple[Any, int, str | None, bool | None]] = [(root, 1, None, None)]

    while stack:
        node, depth, parent_scope, export_ctx = stack.pop()
        if depth > max_depth:
            return None
        node_count += 1
        if node_count > max_nodes:
            return None
        if depth > max_depth_seen:
            max_depth_seen = depth

        if _node_is_error_or_missing(node) or bool(getattr(node, "has_error", False)):
            return None

        ntype = _node_type(node)
        if ntype in _COMMENT_NODE_TYPES:
            start_b = getattr(node, "start_byte", None)
            end_b = getattr(node, "end_byte", None)
            if isinstance(start_b, int) and isinstance(end_b, int) and start_b < end_b:
                extractor.comment_spans.append((start_b, end_b))
            continue

        if ntype in _STRING_LEAF_TYPES:
            continue

        child_parent, child_export = extractor.inspect_symbol(
            node, ntype, parent_scope, export_ctx
        )
        extractor.inspect_import(node, ntype)
        extractor.inspect_exception_handler(node, ntype)
        extractor.inspect_security_and_assertions(node, ntype)

        children = _node_children(node)
        if children:
            for child in reversed(children):
                stack.append((child, depth + 1, child_parent, child_export))

    final_code_only = (
        code_only
        if code_only
        else _mask_comment_spans(text, source_bytes, extractor.comment_spans)
    )
    return {
        "language": norm_lang,
        "parser_backend": f"tree-sitter-{norm_lang}",
        "grammar_source": source_label,
        "code_only_text": final_code_only,
        "symbols": list(extractor.symbols),
        "imports": list(extractor.imports),
        "security_hits": list(extractor.sec_hits),
        "exception_handlers": list(extractor.exc_hits),
        "weak_assertions": list(extractor.weak_asserts),
        "api_signatures": list(extractor.apis),
        "node_count": node_count,
        "max_depth_seen": max_depth_seen,
        "note": (
            f"Tree-sitter CST ({source_label}) extracted {len(extractor.symbols)} declarations "
            f"and {len(extractor.imports)} imports ({node_count} nodes, max depth {max_depth_seen})."
        ),
    }
