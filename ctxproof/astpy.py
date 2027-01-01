"""Python standard-library AST helpers used by rules, dependency analysis and claims.

No repository code is imported or executed: source text is only parsed with
:func:`ast.parse`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

_MUTABLE_DEFAULT_NODES = (
    ast.List,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
)


@dataclass(frozen=True)
class ParseResult:
    """Outcome of parsing one Python source string."""

    tree: ast.Module | None
    error_kind: str | None = None  # "syntax" | "limit" | "value"
    error_message: str | None = None
    error_line: int | None = None


def parse_source(text: str) -> ParseResult:
    """Parse Python source without executing it, classifying parse failures."""

    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        message = exc.msg or "invalid syntax"
        line = exc.lineno if isinstance(exc.lineno, int) and exc.lineno > 0 else None
        return ParseResult(None, "syntax", message, line)
    except ValueError as exc:
        # For example embedded NUL bytes.
        return ParseResult(None, "value", str(exc) or "invalid source value", None)
    except (RecursionError, MemoryError):
        return ParseResult(None, "limit", "parser nesting or size limit exceeded", None)
    return ParseResult(tree, None, None, None)


def _function_nodes(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


_MUTABLE_FACTORIES = frozenset({"list", "dict", "set"})


def _is_mutable_default(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, _MUTABLE_DEFAULT_NODES):
        return True
    # Empty list()/dict()/set() calls create a fresh mutable object per call to the
    # factory, so as a default they share the same mutable instance.
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _MUTABLE_FACTORIES
        and not node.args
        and not node.keywords
    )


def mutable_default_arguments(tree: ast.Module) -> list[tuple[int, int, str]]:
    """Return ``(function_line, default_line, function_name)`` for mutable defaults."""

    hits: list[tuple[int, int, str]] = []
    for node in _function_nodes(tree):
        for default in [*node.args.defaults, *node.args.kw_defaults]:
            if _is_mutable_default(default):
                hits.append((node.lineno, getattr(default, "lineno", node.lineno), node.name))
                break
    hits.sort()
    return hits


def defined_symbols(tree: ast.Module) -> dict[str, int]:
    """Return top-level function, class and constant names mapped to line numbers."""

    symbols: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            symbols.setdefault(node.name, node.lineno)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    symbols.setdefault(target.id, node.lineno)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            symbols.setdefault(node.target.id, node.lineno)
    return symbols


@dataclass(frozen=True)
class ImportRef:
    """One import statement found in a Python module."""

    module: str  # absolute module or package for relative imports; "" for `from . import x`
    names: tuple[str, ...]
    level: int
    line: int


def import_references(tree: ast.Module) -> list[ImportRef]:
    """Return every ``import`` / ``from ... import`` reference in source order."""

    refs: list[ImportRef] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.append(ImportRef(alias.name, (), 0, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            refs.append(
                ImportRef(
                    node.module or "",
                    tuple(alias.name for alias in node.names),
                    node.level or 0,
                    node.lineno,
                )
            )
    refs.sort(key=lambda ref: (ref.line, ref.module, ref.level, ref.names))
    return refs
