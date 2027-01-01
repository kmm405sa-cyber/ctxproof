"""AST rules: Python parsing and AST-only checks on changed Python files."""

from __future__ import annotations

from .. import astpy
from ..paths import suffix
from ..textsafe import clean_inline
from . import make

_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})


def check_ast001(ctx) -> list:
    """Report Python syntax or parse failures introduced by the change."""

    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or suffix(change.path) not in _PYTHON_SUFFIXES:
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        result = astpy.parse_source(text)
        if result.tree is not None:
            continue
        added_lines = {line.number for line in change.added}
        if change.status == "added":
            touches_error = True
        elif result.error_line is None:
            touches_error = bool(added_lines)
        else:
            touches_error = result.error_line in added_lines
        if not touches_error:
            continue
        message = clean_inline(result.error_message or "parse failure")[:160]
        if result.error_kind == "syntax":
            line_no = result.error_line if result.error_line in added_lines else None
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
        result = astpy.parse_source(text)
        if result.tree is None:
            continue
        added_lines = {line.number for line in change.added}
        seen: set[tuple[int, str]] = set()
        for def_line, default_line, name in astpy.mutable_default_arguments(result.tree):
            if change.status != "added" and def_line not in added_lines and default_line not in added_lines:
                continue
            key = (def_line, name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                make(
                    "AST002",
                    f"function '{name}' uses a mutable default argument",
                    file=change.path,
                    line=def_line,
                )
            )
    return findings
