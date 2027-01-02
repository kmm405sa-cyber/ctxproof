"""Deterministic syntax-aware lexers and declaration parsers for multiple languages.

Zero-dependency standard-library lexical tokenizers strip comments and strings
without fragile multi-line regular expressions, extract declarations/imports/APIs,
and detect empty catch handlers, trivial assertions, and suspicious calls only in
executable code tokens. Optional ``tree-sitter`` integration is detected safely at
runtime without modifying core offline guarantees.
"""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable

from .astpy import (
    defined_symbols as python_defined_symbols,
    function_signatures as python_function_signatures,
    import_references as python_import_references,
    parse_source as parse_python_source,
    python_security_hits,
    summarize_ast_structures,
)

MAX_LEXER_CHARS = 512_000


@dataclass(frozen=True)
class SyntaxToken:
    """Single lexical token with 1-based line and column coordinates."""

    kind: str  # ident | keyword | number | string | punct | op
    value: str
    line: int
    col: int


@dataclass(frozen=True)
class ParsedSymbol:
    """Extracted top-level or member declaration from source tokens."""

    name: str
    kind: str
    line: int
    signature: str = ""
    exported: bool | None = None
    parent: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind,
            "line": self.line,
            "signature": self.signature,
            "exported": self.exported,
            "parent": self.parent,
        }


@dataclass(frozen=True)
class ParsedImport:
    """Extracted import / require / include / use dependency reference."""

    module: str
    line: int
    kind: str = "import"

    def to_dict(self) -> dict[str, object]:
        return {"module": self.module, "line": self.line, "kind": self.kind}


@dataclass(frozen=True)
class ExceptionHandlerFinding:
    """Empty or silent exception/catch handler detected in syntax tokens."""

    kind: str
    line: int
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "line": self.line, "detail": self.detail}


@dataclass(frozen=True)
class WeakAssertionFinding:
    """Tautological or constant test assertion detected in test code."""

    line: int
    snippet: str
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"line": self.line, "snippet": self.snippet, "detail": self.detail}


@dataclass(frozen=True)
class SyntaxAnalysisResult:
    """Structured syntax-aware summary for a single source file."""

    language: str
    capability_level: str
    parser_backend: str
    tree_sitter_available: bool
    supported: bool
    code_only_text: str
    symbols: tuple[ParsedSymbol, ...]
    imports: tuple[ParsedImport, ...]
    security_hits: tuple[dict[str, object], ...]
    exception_handlers: tuple[ExceptionHandlerFinding, ...]
    weak_assertions: tuple[WeakAssertionFinding, ...]
    api_signatures: tuple[dict[str, object], ...]
    limitations: tuple[str, ...]
    note: str

    def to_dict(self) -> dict[str, object]:
        return {
            "language": self.language,
            "capability_level": self.capability_level,
            "parser_backend": self.parser_backend,
            "tree_sitter_available": self.tree_sitter_available,
            "supported": self.supported,
            "symbol_count": len(self.symbols),
            "symbols": [s.to_dict() for s in self.symbols],
            "imports": [i.to_dict() for i in self.imports],
            "security_hits": list(self.security_hits),
            "exception_handlers": [e.to_dict() for e in self.exception_handlers],
            "weak_assertions": [w.to_dict() for w in self.weak_assertions],
            "api_signatures": list(self.api_signatures),
            "limitations": list(self.limitations),
            "note": self.note,
        }


def tree_sitter_available() -> bool:
    """Return True only when optional ``tree_sitter`` runtime bindings are installed."""
    from .treesitter_engine import detect_treesitter_languages

    return detect_treesitter_languages().runtime_available


def treesitter_status() -> dict[str, object]:
    """Return runtime and per-language availability for optional Tree-sitter grammars."""
    from .treesitter_engine import detect_treesitter_languages

    return detect_treesitter_languages().to_dict()


EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".lua": "lua",
    ".luau": "luau",
    ".sql": "sql",
}

SYNTAX_KEYWORDS: frozenset[str] = frozenset(
    {
        "async",
        "await",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "create",
        "def",
        "default",
        "defer",
        "do",
        "drop",
        "elif",
        "else",
        "elsif",
        "end",
        "enum",
        "except",
        "export",
        "fn",
        "for",
        "from",
        "func",
        "function",
        "if",
        "impl",
        "import",
        "include",
        "interface",
        "let",
        "local",
        "mod",
        "module",
        "namespace",
        "new",
        "package",
        "private",
        "procedure",
        "protected",
        "pub",
        "public",
        "raise",
        "require",
        "return",
        "select",
        "static",
        "struct",
        "switch",
        "table",
        "throw",
        "trait",
        "truncate",
        "try",
        "type",
        "unsafe",
        "use",
        "using",
        "var",
        "view",
        "void",
        "while",
    }
)

_C_STYLE_LANGS = frozenset(
    {"javascript", "typescript", "go", "rust", "java", "c", "cpp", "csharp", "php"}
)

_LANG_LIMITATIONS: dict[str, tuple[str, ...]] = {
    "python": (
        "Intraprocedural AST and basic data-flow checks only; dynamic metaprogramming, eval/getattr dispatch, and whole-program interprocedural aliasing are out of scope.",
    ),
    "javascript": (
        "Stdlib lexical tokenizer + brace/scope extraction (syntax-aware); does not resolve bundler aliases, runtime prototypes, or full macro/JSX type resolution.",
    ),
    "typescript": (
        "Stdlib lexical tokenizer + brace/scope extraction (syntax-aware); does not run tsc typechecking or infer conditional/mapped generic types.",
    ),
    "go": (
        "Stdlib lexical tokenizer + package/func/struct/interface extraction; does not perform full Go type-checking or go/packages resolution.",
    ),
    "rust": (
        "Stdlib lexical tokenizer handling nested block comments, raw strings, and lifetime tokens; does not expand proc-macros or run borrow/type analysis.",
    ),
    "java": (
        "Stdlib lexical tokenizer + class/method/import extraction; does not resolve annotation processors or bytecode classpath symbols.",
    ),
    "c": (
        "Stdlib lexical tokenizer + function/struct/include extraction; does not evaluate C preprocessor macro expansion or #ifdef branches.",
    ),
    "cpp": (
        "Stdlib lexical tokenizer + class/struct/function/include extraction; does not expand templates, macros, or full C++ overload resolution.",
    ),
    "csharp": (
        "Stdlib lexical tokenizer + namespace/class/method/using extraction; does not invoke Roslyn semantic compilation.",
    ),
    "ruby": (
        "Stdlib lexical tokenizer + def/class/module/require extraction; dynamic define_method and metaprogramming are out of scope.",
    ),
    "php": (
        "Stdlib lexical tokenizer + function/class/use/require extraction; dynamic variable variables and include expressions are limited.",
    ),
    "bash": (
        "Stdlib shell lexer + function/source extraction; complex subshell expansion and eval strings are flagged heuristics rather than full POSIX parsing.",
    ),
    "powershell": (
        "Stdlib PowerShell lexer + function/module/cmdlet extraction; dynamic scriptblock invocation is out of scope.",
    ),
    "lua": (
        "Stdlib Lua lexer handling long brackets and comments + function/require extraction; dynamic table metatables are out of scope.",
    ),
    "luau": (
        "Stdlib Luau lexer + function/local-function/type/export/require extraction; complex generic/table type inference requires external luau-analyze.",
    ),
    "sql": (
        "Stdlib SQL lexer stripping -- and /* */ comments + DDL object extraction; dialect-specific stored procedure bodies have heuristic coverage.",
    ),
}


def detect_language(path_or_lang: str) -> str:
    """Resolve normalized language name from file path or language identifier."""
    lowered = path_or_lang.strip().lower()
    if lowered in _LANG_LIMITATIONS:
        return lowered
    if lowered in {"js"}:
        return "javascript"
    if lowered in {"ts"}:
        return "typescript"
    if lowered in {"c#", "cs"}:
        return "csharp"
    if lowered in {"c++"}:
        return "cpp"
    if lowered in {"ps", "pwsh"}:
        return "powershell"
    if lowered in {"sh", "zsh"}:
        return "bash"
    suffix = PurePosixPath(lowered.replace("\\", "/")).suffix
    return EXT_TO_LANGUAGE.get(suffix, "unknown")


def _mask_span(out: list[str], start: int, end: int) -> None:
    """Replace [start:end] in output buffer with spaces while keeping newlines intact."""
    for idx in range(start, end):
        if out[idx] != "\n":
            out[idx] = " "


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_" or ch == "$"


def _is_ident_cont(ch: str, lang: str = "") -> bool:
    if ch.isalnum() or ch == "_" or ch == "$":
        return True
    return lang == "powershell" and ch == "-"


def lex_source(language: str, text: str, *, mask_strings: bool = False) -> tuple[list[SyntaxToken], str]:
    """Deterministically tokenize ``text`` and return (tokens, stripped_code).

    Comments are always replaced with spaces in ``stripped_code`` while preserving
    newlines. When ``mask_strings=True``, string and regex literal interiors are
    also replaced with spaces so pattern checks never trigger inside literals.
    """
    lang = detect_language(language)
    if len(text) > MAX_LEXER_CHARS:
        text = text[:MAX_LEXER_CHARS]

    n = len(text)
    out = list(text)
    tokens: list[SyntaxToken] = []
    line = 1
    line_start = 0
    i = 0
    last_tok_kind = "other"  # "expr_end" vs "other" (used for JS/TS regex vs divide)
    last_tok_val = ""

    def advance_to(end: int) -> None:
        nonlocal i, line, line_start
        chunk = text[i:end]
        nl = chunk.count("\n")
        if nl:
            line += nl
            last_nl = text.rfind("\n", i, end)
            line_start = last_nl + 1
        i = end

    def emit_string(end: int, col: int, tag: str = "string") -> None:
        nonlocal last_tok_kind, last_tok_val
        tokens.append(SyntaxToken("string", text[i:end], line, col))
        if mask_strings:
            _mask_span(out, i, end)
        last_tok_kind, last_tok_val = "expr_end", tag
        advance_to(end)

    def scan_quoted(quote: str, *, allow_escape: bool = True, allow_newline: bool = True) -> int:
        pos = i + 1
        while pos < n:
            ch = text[pos]
            if not allow_newline and ch == "\n":
                return pos
            if allow_escape and ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == quote:
                if not allow_escape and pos + 1 < n and text[pos + 1] == quote:
                    # Doubled quote escape (SQL '' / PowerShell '' / C# @"...")
                    pos += 2
                    continue
                return pos + 1
            pos += 1
        return n

    def scan_c_block_comment(start_pos: int, *, nested: bool = False) -> int:
        pos = start_pos + 2
        depth = 1
        while pos < n:
            if nested and text[pos : pos + 2] == "/*":
                depth += 1
                pos += 2
                continue
            if text[pos : pos + 2] == "*/":
                depth -= 1
                pos += 2
                if depth == 0:
                    return pos
                continue
            pos += 1
        return n

    def scan_lua_long_bracket(start_pos: int) -> int | None:
        # Matches [=*[ ... ]=*] starting at text[start_pos] == '['
        if start_pos >= n or text[start_pos] != "[":
            return None
        p = start_pos + 1
        eq_count = 0
        while p < n and text[p] == "=":
            eq_count += 1
            p += 1
        if p >= n or text[p] != "[":
            return None
        closing = "]" + ("=" * eq_count) + "]"
        end = text.find(closing, p + 1)
        return (end + len(closing)) if end != -1 else n

    def looks_like_rust_char_literal(pos: int) -> bool:
        if pos + 2 >= n:
            return False
        if text[pos + 1] == "\\":
            close = text.find("'", pos + 3, min(n, pos + 10))
            return close != -1 and "\n" not in text[pos:close]
        return pos + 2 < n and text[pos + 2] == "'" and text[pos + 1] != "\n"

    while i < n:
        ch = text[i]
        col = i - line_start + 1

        if ch == "\n":
            line += 1
            i += 1
            line_start = i
            continue
        if ch in " \t\r\v\f":
            i += 1
            continue

        # 1. Language-specific comments
        if lang in _C_STYLE_LANGS:
            if text[i : i + 2] == "//":
                end = text.find("\n", i + 2)
                end = n if end == -1 else end
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if text[i : i + 2] == "/*":
                end = scan_c_block_comment(i, nested=(lang == "rust"))
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if lang == "php" and ch == "#":
                end = text.find("\n", i + 1)
                end = n if end == -1 else end
                _mask_span(out, i, end)
                advance_to(end)
                continue

        elif lang in {"lua", "luau"}:
            if text[i : i + 2] == "--":
                long_end = scan_lua_long_bracket(i + 2) if i + 2 < n and text[i + 2] == "[" else None
                if long_end is not None:
                    _mask_span(out, i, long_end)
                    advance_to(long_end)
                    continue
                end = text.find("\n", i + 2)
                end = n if end == -1 else end
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if ch == "[":
                long_end = scan_lua_long_bracket(i)
                if long_end is not None:
                    emit_string(long_end, col)
                    continue

        elif lang == "sql":
            if text[i : i + 2] == "--":
                end = text.find("\n", i + 2)
                end = n if end == -1 else end
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if text[i : i + 2] == "/*":
                end = scan_c_block_comment(i)
                _mask_span(out, i, end)
                advance_to(end)
                continue

        elif lang == "powershell":
            if text[i : i + 2] == "<#":
                close = text.find("#>", i + 2)
                end = n if close == -1 else close + 2
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if ch == "#":
                end = text.find("\n", i + 1)
                end = n if end == -1 else end
                _mask_span(out, i, end)
                advance_to(end)
                continue

        elif lang in {"bash", "ruby"}:
            if lang == "ruby" and col == 1 and text[i : i + 6] == "=begin":
                close = text.find("\n=end", i + 6)
                end = n if close == -1 else min(n, close + 5)
                _mask_span(out, i, end)
                advance_to(end)
                continue
            if ch == "#":
                # In bash `#` is only a comment at token start (col==1 or whitespace/op before)
                if lang == "ruby" or i == 0 or text[i - 1] in " \t\r\n;|&(){};":
                    end = text.find("\n", i + 1)
                    end = n if end == -1 else end
                    _mask_span(out, i, end)
                    advance_to(end)
                    continue

        # 2. JS/TS regex literal disambiguation
        if lang in {"javascript", "typescript"} and ch == "/" and last_tok_kind != "expr_end":
            pos = i + 1
            in_class = False
            closed = False
            while pos < n:
                rc = text[pos]
                if rc == "\n":
                    break
                if rc == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]" and in_class:
                    in_class = False
                elif rc == "/" and not in_class:
                    pos += 1
                    while pos < n and text[pos].isalpha():
                        pos += 1
                    closed = True
                    break
                pos += 1
            if closed:
                emit_string(pos, col, "regex")
                continue

        # 3. Triple-quoted strings (Java / C#)
        if lang in {"java", "csharp"} and text[i : i + 3] == '"""':
            end = text.find('"""', i + 3)
            end = n if end == -1 else end + 3
            emit_string(end, col)
            continue

        # 4. Rust raw strings: r"...", r#"..."#, br#"..."#
        if lang == "rust" and ch in {"r", "b"}:
            p = i + 1
            if ch == "b" and p < n and text[p] == "r":
                p += 1
            hashes = 0
            while p < n and text[p] == "#":
                hashes += 1
                p += 1
            if p < n and text[p] == '"' and (ch == "r" or hashes > 0 or text[i : i + 2] == 'b"'):
                if hashes == 0 and ch == "b" and text[i + 1] == '"':
                    end = scan_quoted('"', allow_escape=True)
                else:
                    closer = '"' + ("#" * hashes)
                    pos = text.find(closer, p + 1)
                    end = n if pos == -1 else pos + len(closer)
                emit_string(end, col)
                continue

        # 5. C# verbatim @"..." or $@"..."
        if lang == "csharp" and (text[i : i + 2] == '@"' or text[i : i + 3] == '$@"'):
            start_q = i + (2 if text[i] == "@" else 3)
            pos = start_q
            while pos < n:
                if text[pos] == '"':
                    if pos + 1 < n and text[pos + 1] == '"':
                        pos += 2
                        continue
                    pos += 1
                    break
                pos += 1
            emit_string(pos, col)
            continue

        # 6. Double / Single / Backtick strings
        if ch == '"':
            if lang == "powershell":
                pos = i + 1
                while pos < n:
                    if text[pos] == "`" and pos + 1 < n:
                        pos += 2
                        continue
                    if text[pos] == '"':
                        pos += 1
                        break
                    pos += 1
                end = pos
            else:
                end = scan_quoted('"', allow_escape=True)
            emit_string(end, col)
            continue

        if ch == "'":
            if lang == "rust":
                if looks_like_rust_char_literal(i):
                    end = scan_quoted("'", allow_escape=True, allow_newline=False)
                    emit_string(end, col)
                    continue
                # Otherwise lifetime marker `'a` -> emit op/ident cleanly without hanging
                tokens.append(SyntaxToken("op", "'", line, col))
                last_tok_kind, last_tok_val = "other", "'"
                i += 1
                continue
            allow_esc = lang not in {"bash", "powershell", "sql"}
            end = scan_quoted("'", allow_escape=allow_esc)
            emit_string(end, col)
            continue

        if ch == "`" and lang in {"javascript", "typescript", "go", "luau", "bash", "sql"}:
            allow_esc = lang != "go"
            end = scan_quoted("`", allow_escape=allow_esc)
            emit_string(end, col)
            continue

        # 7. Numbers
        if ch.isdigit():
            p = i + 1
            while p < n and (text[p].isalnum() or text[p] in "._"):
                p += 1
            val = text[i:p]
            tokens.append(SyntaxToken("number", val, line, col))
            last_tok_kind, last_tok_val = "expr_end", val
            advance_to(p)
            continue

        # 8. Identifiers & keywords
        if _is_ident_start(ch):
            p = i + 1
            while p < n and _is_ident_cont(text[p], lang):
                p += 1
            val = text[i:p]
            tok_kind = "keyword" if val.lower() in SYNTAX_KEYWORDS else "ident"
            tokens.append(SyntaxToken(tok_kind, val, line, col))
            last_tok_kind = "expr_end" if tok_kind == "ident" else "other"
            last_tok_val = val
            advance_to(p)
            continue

        # 9. Punctuation vs Operators
        if ch in "(){}[];,.:":
            tokens.append(SyntaxToken("punct", ch, line, col))
            last_tok_kind = "expr_end" if ch in ")]}" else "other"
            last_tok_val = ch
            i += 1
            continue

        # Multi-character operators
        two = text[i : i + 2]
        if two in {"==", "!=", "<=", ">=", "=>", "->", "::", "++", "--", "&&", "||"}:
            tokens.append(SyntaxToken("op", two, line, col))
            last_tok_kind = "expr_end" if two in {"++", "--"} else "other"
            last_tok_val = two
            i += 2
            continue

        tokens.append(SyntaxToken("op", ch, line, col))
        last_tok_kind, last_tok_val = "other", ch
        i += 1

    return tokens, "".join(out)


def strip_comments(path_or_lang: str, text: str) -> str:
    """Return ``text`` with language-accurate comments masked to spaces, preserving newlines."""
    lang = detect_language(path_or_lang)
    if lang == "unknown":
        return text
    if lang == "python":
        # Python tokenizer strips # comments reliably; avoid mangling lines on syntax errors
        import io
        import tokenize

        out = list(text)
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if tok.type == tokenize.COMMENT:
                    start_row, start_col = tok.start
                    end_row, end_col = tok.end
                    if start_row == end_row:
                        lines = text.splitlines(keepends=True)
                        if 1 <= start_row <= len(lines):
                            offset = sum(len(lines[idx]) for idx in range(start_row - 1))
                            _mask_span(out, offset + start_col, offset + end_col)
            return "".join(out)
        except (tokenize.TokenError, IndentationError):
            return text
    _, stripped = lex_source(lang, text)
    return stripped


def strip_comments_and_strings(path_or_lang: str, text: str) -> str:
    """Return ``text`` with comments and string/raw literals masked to spaces."""
    lang = detect_language(path_or_lang)
    if lang == "unknown" or lang == "python":
        return strip_comments(path_or_lang, text)
    _, stripped = lex_source(lang, text, mask_strings=True)
    return stripped


def _collect_paren_signature(tokens: list[SyntaxToken], open_paren_idx: int) -> tuple[str, int]:
    """Read parameter list inside balanced parentheses starting at tokens[open_paren_idx]."""
    if open_paren_idx >= len(tokens) or tokens[open_paren_idx].value != "(":
        return "", open_paren_idx
    depth = 0
    parts: list[str] = []
    idx = open_paren_idx
    while idx < len(tokens):
        val = tokens[idx].value
        if val == "(":
            depth += 1
            if depth == 1:
                idx += 1
                continue
        elif val == ")":
            depth -= 1
            if depth == 0:
                sig = " ".join(parts).strip()
                # Compact spacing around commas/parens/colons
                for old, new in ((" , ", ", "), (" :", ":"), (" : ", ": "), (" ( ", "("), (" )", ")")):
                    sig = sig.replace(old, new)
                return f"({sig})", idx + 1
        parts.append(val)
        if len(parts) > 64:
            return "(...)", idx + 1
        idx += 1
    return "", open_paren_idx + 1


def _strip_quotes(tok: SyntaxToken) -> str:
    v = tok.value
    if len(v) >= 2 and v[0] == v[-1] and v[0] in {"'", '"', "`"}:
        return v[1:-1]
    return v


def _extract_imports(lang: str, tokens: list[SyntaxToken]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    seen: set[tuple[str, int]] = set()
    n = len(tokens)
    i = 0

    def add(mod: str, line: int, kind: str = "import") -> None:
        cleaned = mod.strip().strip("\"'`")
        if cleaned and (cleaned, line) not in seen:
            seen.add((cleaned, line))
            imports.append(ParsedImport(module=cleaned, line=line, kind=kind))

    while i < n:
        tok = tokens[i]
        low = tok.value.lower()

        if lang in {"javascript", "typescript"}:
            if low == "import" and i + 1 < n:
                # import ... from 'x'  OR import 'x'
                j = i + 1
                while j < n and tokens[j].value not in {";", "\n"} and j - i < 24:
                    if tokens[j].kind == "string":
                        add(_strip_quotes(tokens[j]), tok.line, "import")
                        break
                    j += 1
            elif tok.value == "require" and i + 2 < n and tokens[i + 1].value == "(" and tokens[i + 2].kind == "string":
                add(_strip_quotes(tokens[i + 2]), tok.line, "require")

        elif lang == "go":
            if low == "import" and i + 1 < n:
                if tokens[i + 1].kind == "string":
                    add(_strip_quotes(tokens[i + 1]), tok.line, "import")
                elif tokens[i + 1].value == "(":
                    j = i + 2
                    while j < n and tokens[j].value != ")":
                        if tokens[j].kind == "string":
                            add(_strip_quotes(tokens[j]), tokens[j].line, "import")
                        j += 1
                    i = j

        elif lang == "rust" and low == "use":
            parts: list[str] = []
            j = i + 1
            while j < n and tokens[j].value not in {";", "{"}:
                parts.append(tokens[j].value)
                j += 1
            if parts:
                add("".join(parts), tok.line, "use")

        elif lang == "java" and low == "import":
            parts = []
            j = i + 1
            if j < n and tokens[j].value == "static":
                j += 1
            while j < n and tokens[j].value != ";":
                parts.append(tokens[j].value)
                j += 1
            if parts:
                add("".join(parts), tok.line, "import")

        elif lang in {"c", "cpp"} and tok.value == "#" and i + 2 < n and tokens[i + 1].value == "include":
            if tokens[i + 2].kind == "string":
                add(_strip_quotes(tokens[i + 2]), tok.line, "include")
            elif tokens[i + 2].value == "<":
                parts = []
                j = i + 3
                while j < n and tokens[j].value != ">":
                    parts.append(tokens[j].value)
                    j += 1
                if parts:
                    add("".join(parts), tok.line, "include")

        elif lang == "csharp" and low == "using" and i + 1 < n and tokens[i + 1].value != "(":
            parts = []
            j = i + 1
            while j < n and tokens[j].value not in {";", "="}:
                parts.append(tokens[j].value)
                j += 1
            if parts and tokens[j : j + 1] and tokens[j].value == ";":
                add("".join(parts), tok.line, "using")

        elif lang in {"ruby", "php", "lua", "luau"} and low in {"require", "require_relative", "use", "include"}:
            if i + 1 < n and tokens[i + 1].kind == "string":
                add(_strip_quotes(tokens[i + 1]), tok.line, low)
            elif i + 2 < n and tokens[i + 1].value == "(" and tokens[i + 2].kind == "string":
                add(_strip_quotes(tokens[i + 2]), tok.line, low)

        elif lang == "bash" and low in {"source", "."}:
            if i + 1 < n and tokens[i + 1].kind in {"string", "ident"}:
                add(_strip_quotes(tokens[i + 1]), tok.line, "source")

        elif lang == "powershell" and tok.value.lower() == "import-module" and i + 1 < n:
            add(_strip_quotes(tokens[i + 1]), tok.line, "import-module")

        i += 1
    return imports


def _extract_symbols(lang: str, tokens: list[SyntaxToken]) -> tuple[list[ParsedSymbol], list[dict[str, object]]]:
    """Extract declarations & public API signatures across supported languages."""
    symbols: list[ParsedSymbol] = []
    apis: list[dict[str, object]] = []
    seen: set[tuple[str, str, int]] = set()
    n = len(tokens)
    brace_depth = 0
    scope_stack: list[tuple[int, str]] = []

    def add_sym(name: str, kind: str, line: int, sig: str = "", exported: bool | None = None) -> None:
        if not name or name in {"if", "for", "while", "switch", "catch", "else"}:
            return
        parent = scope_stack[-1][1] if scope_stack else None
        key = (name, kind, line)
        if key in seen:
            return
        seen.add(key)
        sym = ParsedSymbol(name=name, kind=kind, line=line, signature=sig, exported=exported, parent=parent)
        symbols.append(sym)
        if exported is not False and kind in {"function", "method", "class", "struct", "interface", "trait", "procedure"}:
            apis.append(
                {
                    "name": f"{parent}.{name}" if parent and kind in {"method", "function"} else name,
                    "kind": kind,
                    "line": line,
                    "signature": sig,
                    "exported": exported,
                }
            )

    i = 0
    while i < n:
        tok = tokens[i]
        val = tok.value
        low = val.lower()

        if val == "{":
            brace_depth += 1
        elif val == "}":
            brace_depth = max(0, brace_depth - 1)
            while scope_stack and scope_stack[-1][0] > brace_depth:
                scope_stack.pop()

        prev = tokens[i - 1].value.lower() if i > 0 else ""
        prev2 = tokens[i - 2].value.lower() if i > 1 else ""

        if lang in {"javascript", "typescript"}:
            exported = True if "export" in {prev, prev2} else None
            if low in {"function", "class", "interface", "type", "enum"} and i + 1 < n:
                nxt = tokens[i + 1]
                name = nxt.value if nxt.kind == "ident" else ""
                if nxt.value == "*" and i + 2 < n and tokens[i + 2].kind == "ident":
                    name = tokens[i + 2].value
                if name:
                    sig = ""
                    if low == "function":
                        p_idx = i + (3 if nxt.value == "*" else 2)
                        if p_idx < n and tokens[p_idx].value == "(":
                            sig, _ = _collect_paren_signature(tokens, p_idx)
                    add_sym(name, low, tok.line, sig=sig, exported=exported)
                    if low in {"class", "interface"}:
                        scope_stack.append((brace_depth + 1, name))
            elif low in {"const", "let", "var"} and i + 3 < n and tokens[i + 1].kind == "ident" and tokens[i + 2].value == "=":
                rhs_start = i + 3
                if rhs_start < n and tokens[rhs_start].value == "async":
                    rhs_start += 1
                if rhs_start < n and tokens[rhs_start].value in {"function", "("}:
                    sig = ""
                    if tokens[rhs_start].value == "(":
                        sig, after = _collect_paren_signature(tokens, rhs_start)
                        if after < n and tokens[after].value == "=>":
                            add_sym(tokens[i + 1].value, "function", tok.line, sig=sig, exported=exported)
                    else:
                        add_sym(tokens[i + 1].value, "function", tok.line, exported=exported)

        elif lang == "go":
            if low == "func" and i + 1 < n:
                if tokens[i + 1].value == "(":
                    # Method: func (r *Receiver) Name(...)
                    _, after_recv = _collect_paren_signature(tokens, i + 1)
                    if after_recv < n and tokens[after_recv].kind == "ident":
                        mname = tokens[after_recv].value
                        sig, _ = _collect_paren_signature(tokens, after_recv + 1) if after_recv + 1 < n else ("", 0)
                        add_sym(mname, "method", tok.line, sig=sig, exported=mname[0].isupper())
                elif tokens[i + 1].kind == "ident":
                    fname = tokens[i + 1].value
                    sig, _ = _collect_paren_signature(tokens, i + 2) if i + 2 < n else ("", 0)
                    add_sym(fname, "function", tok.line, sig=sig, exported=fname[0].isupper())
            elif low == "type" and i + 2 < n and tokens[i + 1].kind == "ident":
                tname = tokens[i + 1].value
                kind = tokens[i + 2].value.lower()
                if kind not in {"struct", "interface"}:
                    kind = "type"
                add_sym(tname, kind, tok.line, exported=tname[0].isupper())

        elif lang == "rust":
            exported = True if "pub" in {prev, prev2} else False
            _rust_non_fn_keywords = {
                "if",
                "for",
                "while",
                "loop",
                "match",
                "return",
                "else",
                "fn",
                "struct",
                "enum",
                "trait",
                "impl",
                "pub",
                "mod",
                "use",
                "let",
                "const",
                "static",
                "type",
                "async",
                "unsafe",
                "where",
            }
            if (
                low == "fn"
                and i + 1 < n
                and tokens[i + 1].kind in {"ident", "keyword"}
                and tokens[i + 1].value.lower() not in _rust_non_fn_keywords
            ):
                sig = ""
                j = i + 2
                if j < n and tokens[j].value == "<":
                    while j < n and tokens[j].value != ">" and j - i < 20:
                        j += 1
                    j += 1
                if j < n and tokens[j].value == "(":
                    sig, _ = _collect_paren_signature(tokens, j)
                add_sym(tokens[i + 1].value, "method" if scope_stack else "function", tok.line, sig=sig, exported=exported)
            elif low in {"struct", "enum", "trait", "mod"} and i + 1 < n and tokens[i + 1].kind == "ident":
                add_sym(tokens[i + 1].value, low, tok.line, exported=exported)
            elif low == "impl" and i + 1 < n:
                j = i + 1
                while j < n and tokens[j].value not in {"{", ";"} and tokens[j].kind != "ident":
                    j += 1
                if j < n and tokens[j].kind == "ident":
                    scope_stack.append((brace_depth + 1, tokens[j].value))

        elif lang in {"java", "csharp", "php"}:
            vis = True if "public" in {prev, prev2} else (False if prev in {"private", "protected"} else None)
            if low in {"class", "interface", "enum", "struct", "trait"} and i + 1 < n and tokens[i + 1].kind == "ident":
                cname = tokens[i + 1].value
                add_sym(cname, low, tok.line, exported=vis)
                scope_stack.append((brace_depth + 1, cname))
            elif lang == "php" and low == "function" and i + 1 < n and tokens[i + 1].kind == "ident":
                sig, _ = _collect_paren_signature(tokens, i + 2) if i + 2 < n else ("", 0)
                add_sym(tokens[i + 1].value, "method" if scope_stack else "function", tok.line, sig=sig, exported=vis)
            elif lang in {"java", "csharp"} and tok.kind == "ident" and i + 1 < n and tokens[i + 1].value == "(":
                if scope_stack and prev in {"public", "private", "protected", "static", "void", "async", "override", "int", "bool", "string", "task"} or (
                    i > 0 and tokens[i - 1].kind == "ident"
                ):
                    if prev not in {"return", "new", "throw"}:
                        sig, after = _collect_paren_signature(tokens, i + 1)
                        if after < n and tokens[after].value in {"{", "=>", ":"}:
                            add_sym(tok.value, "method", tok.line, sig=sig, exported=vis)

        elif lang in {"c", "cpp"}:
            if low in {"struct", "class", "enum"} and i + 2 < n and tokens[i + 1].kind == "ident" and tokens[i + 2].value in {"{", ":"}:
                cname = tokens[i + 1].value
                add_sym(cname, low, tok.line)
                scope_stack.append((brace_depth + 1, cname))
            elif brace_depth == 0 and tok.kind == "ident" and i + 1 < n and tokens[i + 1].value == "(" and i > 0:
                if tokens[i - 1].kind in {"ident", "keyword"} and prev not in {"return", "sizeof", "typedef"}:
                    sig, after = _collect_paren_signature(tokens, i + 1)
                    if after < n and tokens[after].value == "{":
                        add_sym(tok.value, "function", tok.line, sig=sig)

        elif lang == "ruby":
            if low == "def" and i + 1 < n:
                fname = tokens[i + 1].value
                if fname == "self" and i + 3 < n and tokens[i + 2].value == ".":
                    fname = f"self.{tokens[i + 3].value}"
                add_sym(fname, "method" if scope_stack else "function", tok.line)
            elif low in {"class", "module"} and i + 1 < n and tokens[i + 1].kind == "ident":
                cname = tokens[i + 1].value
                add_sym(cname, low, tok.line)

        elif lang in {"lua", "luau"}:
            is_local = prev == "local"
            if low == "function" and i + 1 < n:
                # Handles `function mod:Method(...)`, `function mod.Fn(...)`, or `local function foo(...)`
                j = i + 1
                name_parts: list[str] = []
                while j < n and tokens[j].value != "(" and j - i < 8:
                    name_parts.append(tokens[j].value)
                    j += 1
                fname = "".join(name_parts)
                sig, _ = _collect_paren_signature(tokens, j) if j < n and tokens[j].value == "(" else ("", 0)
                if fname:
                    kind = "method" if (":" in fname or "." in fname) else "function"
                    add_sym(fname, kind, tok.line, sig=sig, exported=(not is_local))
            elif lang == "luau" and low == "type" and i + 1 < n and tokens[i + 1].kind == "ident":
                add_sym(tokens[i + 1].value, "type", tok.line, exported=(prev == "export"))

        elif lang == "bash":
            if low == "function" and i + 1 < n and tokens[i + 1].kind == "ident":
                add_sym(tokens[i + 1].value, "function", tok.line)
            elif tok.kind == "ident" and i + 3 < n and tokens[i + 1].value == "(" and tokens[i + 2].value == ")" and tokens[i + 3].value == "{":
                add_sym(tok.value, "function", tok.line)

        elif lang == "powershell":
            if low in {"function", "filter", "workflow"} and i + 1 < n and tokens[i + 1].kind == "ident":
                add_sym(tokens[i + 1].value, "function", tok.line)
            elif low in {"class", "enum"} and i + 1 < n and tokens[i + 1].kind == "ident":
                add_sym(tokens[i + 1].value, low, tok.line)

        elif lang == "sql":
            if low == "create" and i + 2 < n:
                j = i + 1
                if j + 1 < n and tokens[j].value.lower() == "or" and tokens[j + 1].value.lower() == "replace":
                    j += 2
                if j < n and tokens[j].value.lower() in {"table", "view", "procedure", "function", "index"}:
                    kind = tokens[j].value.lower()
                    k = j + 1
                    while k + 2 < n and tokens[k].value.lower() in {"if", "not", "exists"}:
                        k += 1
                    if k < n and tokens[k].kind in {"ident", "string"}:
                        add_sym(_strip_quotes(tokens[k]), kind, tok.line)

        i += 1

    return symbols, apis


def _extract_security_and_quality_signals(
    lang: str, tokens: list[SyntaxToken], code_only_text: str
) -> tuple[list[dict[str, object]], list[ExceptionHandlerFinding], list[WeakAssertionFinding]]:
    """Inspect executable tokens for dangerous calls, empty catches, and trivial assertions."""
    sec_hits: list[dict[str, object]] = []
    exc_hits: list[ExceptionHandlerFinding] = []
    weak_asserts: list[WeakAssertionFinding] = []
    lines = code_only_text.splitlines()
    n = len(tokens)

    for i, tok in enumerate(tokens):
        low = tok.value.lower()
        nxt = tokens[i + 1] if i + 1 < n else None
        prev = tokens[i - 1] if i > 0 else None

        # 1. Empty catch handlers: `catch (e) {}` or `catch {}`
        if low == "catch" and lang in {"javascript", "typescript", "java", "csharp", "cpp", "php"}:
            j = i + 1
            if j < n and tokens[j].value == "(":
                _, j = _collect_paren_signature(tokens, j)
            if j + 1 < n and tokens[j].value == "{" and tokens[j + 1].value == "}":
                exc_hits.append(
                    ExceptionHandlerFinding(
                        kind="empty_catch",
                        line=tok.line,
                        detail=f"Empty catch handler at line {tok.line} silently swallows exceptions.",
                    )
                )

        # 2. Syntax-aware dangerous constructs (NEVER triggered inside stripped comments!)
        if lang in {"javascript", "typescript"}:
            if tok.value in {"eval", "Function"} and nxt and nxt.value == "(":
                if prev and prev.value == "new" and tok.value == "Function":
                    sec_hits.append({"kind": "dynamic_eval", "name": "new Function", "line": tok.line})
                elif tok.value == "eval" and (prev is None or prev.value not in {".", "?."}):
                    sec_hits.append({"kind": "dynamic_eval", "name": "eval", "line": tok.line})
            elif tok.value == "dangerouslySetInnerHTML":
                sec_hits.append({"kind": "dom_injection_sink", "name": "dangerouslySetInnerHTML", "line": tok.line})
            elif tok.value in {"execSync", "spawnSync"} and nxt and nxt.value == "(":
                sec_hits.append({"kind": "process_exec", "name": tok.value, "line": tok.line})

        elif lang == "go":
            if tok.value == "Command" and prev and prev.value == "." and i >= 2 and tokens[i - 2].value == "exec":
                sec_hits.append({"kind": "process_exec", "name": "exec.Command", "line": tok.line})

        elif lang == "rust":
            if tok.value == "unsafe" and nxt and nxt.value == "{":
                sec_hits.append({"kind": "unsafe_block", "name": "unsafe {}", "line": tok.line})

        elif lang == "php":
            if tok.value in {"eval", "shell_exec", "exec", "system", "passthru"} and nxt and nxt.value == "(":
                sec_hits.append({"kind": "process_or_eval", "name": tok.value, "line": tok.line})

        elif lang in {"lua", "luau"}:
            if tok.value in {"loadstring", "setfenv", "getfenv"} and nxt and nxt.value == "(":
                sec_hits.append({"kind": "dynamic_eval", "name": tok.value, "line": tok.line})

        elif lang == "powershell":
            if low in {"invoke-expression", "iex"}:
                sec_hits.append({"kind": "dynamic_eval", "name": tok.value, "line": tok.line})

        elif lang == "sql":
            if low == "xp_cmdshell":
                sec_hits.append({"kind": "process_exec", "name": "xp_cmdshell", "line": tok.line})

        # 3. Tautological assertions across JS/TS/Java/C#/Go/Lua/Luau
        if lang in {"javascript", "typescript"} and tok.value == "expect" and i + 5 < n:
            # expect(true).toBe(true) or expect(1).toEqual(1)
            if (
                tokens[i + 1].value == "("
                and tokens[i + 2].value in {"true", "false", "1", "0"}
                and tokens[i + 3].value == ")"
                and tokens[i + 4].value == "."
                and tokens[i + 5].value in {"toBe", "toEqual", "toStrictEqual"}
                and i + 8 < n
                and tokens[i + 6].value == "("
                and tokens[i + 7].value == tokens[i + 2].value
                and tokens[i + 8].value == ")"
            ):
                snippet = lines[tok.line - 1].strip() if 1 <= tok.line <= len(lines) else tok.value
                weak_asserts.append(
                    WeakAssertionFinding(
                        line=tok.line,
                        snippet=snippet[:120],
                        detail=f"Tautological constant assertion `{tokens[i + 2].value} == {tokens[i + 7].value}`.",
                    )
                )
        elif low in {"asserttrue", "assert"} and i + 3 < n and tokens[i + 1].value == "(":
            if tokens[i + 2].value.lower() == "true" and tokens[i + 3].value == ")":
                snippet = lines[tok.line - 1].strip() if 1 <= tok.line <= len(lines) else tok.value
                weak_asserts.append(
                    WeakAssertionFinding(
                        line=tok.line,
                        snippet=snippet[:120],
                        detail="Tautological constant assertion comparing true unconditionally.",
                    )
                )

    return sec_hits, exc_hits, weak_asserts


def _format_py_sig(sig: Any) -> str:
    if callable(getattr(sig, "key", None)):
        return str(sig.key())
    parts = list(getattr(sig, "pos_params", ()))
    if getattr(sig, "has_vararg", False):
        parts.append("*args")
    elif getattr(sig, "kwonly_params", ()):
        parts.append("*")
    parts.extend(getattr(sig, "kwonly_params", ()))
    if getattr(sig, "has_kwarg", False):
        parts.append("**kwargs")
    ret = getattr(sig, "returns", None)
    base = f"({', '.join(parts)})"
    return f"{base} -> {ret}" if ret else base


def _coerce_ts_result(
    lang: str,
    text: str,
    ts_res: dict[str, object],
    *,
    ts_avail: bool,
) -> SyntaxAnalysisResult:
    raw_syms = ts_res.get("symbols") or ()
    syms = tuple(
        item
        if isinstance(item, ParsedSymbol)
        else ParsedSymbol(
            name=str(item["name"]),
            kind=str(item.get("kind", "symbol")),
            line=int(item.get("line", 0)),
            signature=str(item.get("signature", "")),
            exported=item.get("exported"),
            parent=item.get("parent"),
        )
        for item in raw_syms  # type: ignore[union-attr]
    )
    raw_imps = ts_res.get("imports") or ()
    imps = tuple(
        item
        if isinstance(item, ParsedImport)
        else ParsedImport(
            module=str(item["module"]),
            line=int(item.get("line", 0)),
            kind=str(item.get("kind", "import")),
        )
        for item in raw_imps  # type: ignore[union-attr]
    )
    raw_excs = ts_res.get("exception_handlers") or ()
    excs = tuple(
        item
        if isinstance(item, ExceptionHandlerFinding)
        else ExceptionHandlerFinding(
            kind=str(item.get("kind", "empty_catch")),
            line=int(item.get("line", 0)),
            detail=str(item.get("detail", "")),
        )
        for item in raw_excs  # type: ignore[union-attr]
    )
    raw_weak = ts_res.get("weak_assertions") or ()
    weaks = tuple(
        item
        if isinstance(item, WeakAssertionFinding)
        else WeakAssertionFinding(
            line=int(item.get("line", 0)),
            snippet=str(item.get("snippet", "")),
            detail=str(item.get("detail", "")),
        )
        for item in raw_weak  # type: ignore[union-attr]
    )
    raw_sec = ts_res.get("security_hits") or ()
    sec_hits = tuple(dict(item) for item in raw_sec)  # type: ignore[arg-type]
    raw_apis = ts_res.get("api_signatures") or ()
    apis = tuple(dict(item) for item in raw_apis)  # type: ignore[arg-type]
    backend = str(ts_res.get("parser_backend") or f"tree-sitter-{lang}")
    code_only = str(ts_res.get("code_only_text") or text)
    note = str(
        ts_res.get("note")
        or f"Tree-sitter CST ({backend}) extracted {len(syms)} declarations and {len(imps)} imports."
    )
    limitations = (
        f"Optional {backend} CST parser; performs structural AST-aware extraction without external compilation or typechecking.",
    )
    return SyntaxAnalysisResult(
        language=lang,
        capability_level="ast-aware",
        parser_backend=backend,
        tree_sitter_available=ts_avail,
        supported=True,
        code_only_text=code_only,
        symbols=syms,
        imports=imps,
        security_hits=sec_hits,
        exception_handlers=excs,
        weak_assertions=weaks,
        api_signatures=apis,
        limitations=limitations,
        note=note,
    )


def analyze_syntax(
    path_or_lang: str,
    text: str,
    *,
    loader: Any = None,
) -> SyntaxAnalysisResult:
    """Run deterministic AST (Python / optional Tree-sitter) or syntax-aware token analysis."""
    from .treesitter_engine import analyze_with_treesitter, detect_treesitter_languages

    lang = detect_language(path_or_lang)
    ts_status = detect_treesitter_languages()
    ts_avail = ts_status.runtime_available

    if lang == "unknown":
        return SyntaxAnalysisResult(
            language="unknown",
            capability_level="unsupported",
            parser_backend="none",
            tree_sitter_available=ts_avail,
            supported=False,
            code_only_text=text,
            symbols=(),
            imports=(),
            security_hits=(),
            exception_handlers=(),
            weak_assertions=(),
            api_signatures=(),
            limitations=("No syntax or semantic parser is registered for this file extension.",),
            note="Unsupported language; static syntax verification is not available.",
        )

    if lang == "python":
        if loader is not None:
            ts_py = analyze_with_treesitter(
                "python",
                text,
                code_only=strip_comments("python", text),
                loader=loader,
            )
            if ts_py is not None:
                return _coerce_ts_result("python", text, ts_py, ts_avail=ts_avail)

        parsed = parse_python_source(text)
        if parsed.tree is None:
            return SyntaxAnalysisResult(
                language="python",
                capability_level="ast-aware",
                parser_backend="python-stdlib-ast",
                tree_sitter_available=ts_avail,
                supported=False,
                code_only_text=text,
                symbols=(),
                imports=(),
                security_hits=(),
                exception_handlers=(),
                weak_assertions=(),
                api_signatures=(),
                limitations=_LANG_LIMITATIONS["python"],
                note=f"Python syntax error prevented AST parse: {parsed.error_message or parsed.error_kind or 'error'}",
            )
        syms_raw = python_defined_symbols(parsed.tree)
        sigs_raw = python_function_signatures(parsed.tree)
        imports_raw = python_import_references(parsed.tree)
        sec_raw = python_security_hits(parsed.tree)
        struct_summary = summarize_ast_structures(parsed.tree)
        syms = tuple(
            ParsedSymbol(
                name=str(name),
                kind=(
                    str(info.get("kind", "symbol"))
                    if isinstance(info, dict)
                    else ("function" if str(name) in sigs_raw else "symbol")
                ),
                line=int(info.get("line", 0)) if isinstance(info, dict) else int(info),
                exported=not str(name).startswith("_"),
            )
            for name, info in sorted(syms_raw.items())
        )
        imports = tuple(
            ParsedImport(
                module=(mod.module or ".") if hasattr(mod, "module") else str(mod),
                line=int(getattr(mod, "line", 0)),
                kind="import",
            )
            for mod in sorted(
                imports_raw,
                key=lambda item: (
                    int(getattr(item, "line", 0)),
                    str(getattr(item, "module", item)),
                ),
            )
        )
        sec_dicts = tuple(
            item
            if isinstance(item, dict)
            else {"rule": item[0], "message": item[1], "line": item[2]}
            for item in sec_raw
        )
        apis = tuple(
            {
                "name": sig.name,
                "kind": "async_function" if sig.is_async else "function",
                "line": sig.line,
                "signature": _format_py_sig(sig),
                "exported": not sig.name.startswith("_"),
            }
            for sig in sorted(sigs_raw.values(), key=lambda item: item.line)
        )
        return SyntaxAnalysisResult(
            language="python",
            capability_level="ast-aware",
            parser_backend="python-stdlib-ast",
            tree_sitter_available=ts_avail,
            supported=True,
            code_only_text=strip_comments("python", text),
            symbols=syms,
            imports=imports,
            security_hits=sec_dicts,
            exception_handlers=(),
            weak_assertions=(),
            api_signatures=apis,
            limitations=_LANG_LIMITATIONS["python"],
            note=(
                f"Python stdlib AST ({struct_summary.get('signatures', 0)} signatures, "
                f"{struct_summary.get('top_level_symbols', 0)} symbols)."
            ),
        )

    ts_target = path_or_lang if path_or_lang.lower().endswith(".tsx") else lang
    code_only_pre = strip_comments(lang, text)
    ts_res = analyze_with_treesitter(
        ts_target,
        text,
        code_only=code_only_pre,
        loader=loader,
    )
    if ts_res is not None:
        return _coerce_ts_result(lang, text, ts_res, ts_avail=ts_avail)

    tokens, code_only = lex_source(lang, text)
    imports = _extract_imports(lang, tokens)
    symbols, apis = _extract_symbols(lang, tokens)
    sec_hits, exc_hits, weak_asserts = _extract_security_and_quality_signals(lang, tokens, code_only)
    return SyntaxAnalysisResult(
        language=lang,
        capability_level="syntax-aware",
        parser_backend="ctxproof-lexer-v1",
        tree_sitter_available=ts_avail,
        supported=True,
        code_only_text=code_only,
        symbols=tuple(symbols),
        imports=tuple(imports),
        security_hits=tuple(sec_hits),
        exception_handlers=tuple(exc_hits),
        weak_assertions=tuple(weak_asserts),
        api_signatures=tuple(apis),
        limitations=_LANG_LIMITATIONS.get(lang, ()),
        note=(
            f"Deterministic syntax-aware lexer extracted {len(symbols)} declarations and "
            f"{len(imports)} imports ({len(tokens)} tokens)."
        ),
    )


def compare_syntax_apis(old_res: SyntaxAnalysisResult, new_res: SyntaxAnalysisResult) -> dict[str, object]:
    """Compare public declarations/signatures between two ``SyntaxAnalysisResult`` snapshots."""
    old_map = {str(item["name"]): item for item in old_res.api_signatures if item.get("exported") is not False}
    new_map = {str(item["name"]): item for item in new_res.api_signatures if item.get("exported") is not False}
    removed = sorted(name for name in old_map if name not in new_map)
    added = sorted(name for name in new_map if name not in old_map)
    signature_changed = sorted(
        name
        for name in old_map
        if name in new_map and old_map[name].get("signature") != new_map[name].get("signature")
    )
    return {
        "language": new_res.language,
        "capability_level": new_res.capability_level,
        "compatible": not removed and not signature_changed,
        "removed": removed,
        "added": added,
        "signature_changed": signature_changed,
    }


def parser_capability_matrix() -> list[dict[str, object]]:
    """Return honest capability matrix and documented limitations across languages."""
    from .treesitter_engine import detect_treesitter_languages

    ts_status = detect_treesitter_languages()
    ts_avail = ts_status.runtime_available
    installed_set = set(ts_status.installed_languages)
    rows: list[dict[str, object]] = []
    exts_by_lang: dict[str, list[str]] = {}
    for ext, lang in sorted(EXT_TO_LANGUAGE.items()):
        exts_by_lang.setdefault(lang, []).append(ext)
    for lang in sorted(_LANG_LIMITATIONS):
        is_py = lang == "python"
        has_ts = lang in installed_set and not is_py
        rows.append(
            {
                "language": lang,
                "extensions": exts_by_lang.get(lang, []),
                "capability_level": "ast-aware" if (is_py or has_ts) else "syntax-aware",
                "parser_backend": (
                    "python-stdlib-ast"
                    if is_py
                    else (f"tree-sitter-{lang}" if has_ts else "ctxproof-lexer-v1")
                ),
                "optional_tree_sitter_detected": ts_avail,
                "tree_sitter_grammar_installed": lang in installed_set,
                "limitations": list(_LANG_LIMITATIONS[lang]),
            }
        )
    return rows


def collect_file_syntax_issues(paths: Iterable[tuple[str, str]]) -> dict[str, list[dict[str, object]]]:
    """Utility summarizing syntax-aware security/exception/weak-test findings for file pairs."""
    out: dict[str, list[dict[str, object]]] = {"security_hits": [], "exception_handlers": [], "weak_assertions": []}
    for rel_path, content in paths:
        res = analyze_syntax(rel_path, content)
        for hit in res.security_hits:
            out["security_hits"].append({"file": rel_path, **hit})
        for exc in res.exception_handlers:
            out["exception_handlers"].append({"file": rel_path, **exc.to_dict()})
        for weak in res.weak_assertions:
            out["weak_assertions"].append({"file": rel_path, **weak.to_dict()})
    return out
