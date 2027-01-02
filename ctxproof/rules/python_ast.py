"""AST rules: Python parsing and AST-only checks on changed Python files."""

from __future__ import annotations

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
