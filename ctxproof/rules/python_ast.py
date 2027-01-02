"""AST rules: Python parsing and AST-only checks on changed Python files."""

from __future__ import annotations

from .. import astpy, lang_parsers
from ..paths import is_code_path, suffix
from ..textsafe import clean_inline
from . import make

_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
_SYNTAX_EXCEPT_LANGS = frozenset({"javascript", "typescript", "java", "csharp", "cpp", "php"})


def check_ast001(ctx) -> list:
    """Report Python syntax or parse failures introduced by the change."""

    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or suffix(change.path) not in _PYTHON_SUFFIXES:
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        info = ctx.python_analysis(change.path, text)
        if info.get("ok"):
            continue
        added_lines = {line.number for line in change.added}
        error_line = info.get("error_line")
        if change.status == "added":
            touches_error = True
        elif error_line is None:
            touches_error = bool(added_lines)
        else:
            touches_error = error_line in added_lines
        if not touches_error:
            continue
        message = clean_inline(info.get("error_message") or "parse failure")[:160]
        if info.get("error_kind") == "syntax":
            line_no = error_line if isinstance(error_line, int) and error_line in added_lines else None
            findings.append(
                make("AST001", f"Python syntax error: {message}", file=change.path, line=line_no)
            )
        else:
            findings.append(
                make(
                    "AST001",
                    f"Python source could not be parsed ({message})",
                    file=change.path,
                )
            )
    return findings


def check_ast002(ctx) -> list:
    """Report mutable literal defaults on functions touched by the change."""

    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or suffix(change.path) not in _PYTHON_SUFFIXES:
            continue
        if not change.added and change.status != "added":
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        info = ctx.python_analysis(change.path, text)
        if not info.get("ok"):
            continue
        added_lines = {line.number for line in change.added}
        seen: set[tuple[int, str]] = set()
        for def_line, default_line, name in info.get("mutable_defaults", []):
            if change.status != "added" and def_line not in added_lines and default_line not in added_lines:
                continue
            key = (int(def_line), str(name))
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                make(
                    "AST002",
                    f"function '{name}' uses a mutable default argument",
                    file=change.path,
                    line=int(def_line),
                )
            )
    return findings


def check_ast003(ctx) -> list:
    """Report newly added silent bare/broad exception handlers or empty catch blocks."""
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or not is_code_path(change.path):
            continue
        if not change.added and change.status != "added":
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        added_lines = {line.number for line in change.added}
        ext = suffix(change.path)
        if ext in _PYTHON_SUFFIXES:
            parsed = astpy.parse_source(text)
            if parsed.tree is None:
                continue
            for item in astpy.silent_exception_handlers(parsed.tree):
                line_no = int(item["line"])
                if change.status != "added" and line_no not in added_lines:
                    continue
                findings.append(
                    make("AST003", str(item["detail"]), file=change.path, line=line_no)
                )
            continue

        lang = lang_parsers.detect_language(change.path)
        if lang in _SYNTAX_EXCEPT_LANGS:
            syn = lang_parsers.analyze_syntax(change.path, text)
            for exc in syn.exception_handlers:
                if change.status != "added" and exc.line not in added_lines:
                    continue
                findings.append(make("AST003", exc.detail, file=change.path, line=exc.line))
    return findings


def check_ast004(ctx) -> list:
    """Report unreachable Python statements directly following return/raise/break/continue."""
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or suffix(change.path) not in _PYTHON_SUFFIXES:
            continue
        if not change.added and change.status != "added":
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        parsed = astpy.parse_source(text)
        if parsed.tree is None:
            continue
        added_lines = {line.number for line in change.added}
        for item in astpy.unreachable_statements(parsed.tree):
            line_no = int(item["line"])
            if change.status != "added" and line_no not in added_lines:
                continue
            findings.append(
                make("AST004", str(item["detail"]), file=change.path, line=line_no)
            )
    return findings
