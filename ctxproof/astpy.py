"""Python standard-library AST engine for security, signature, import, and API analysis.

No repository code is ever imported or executed: source text is strictly parsed
as data using :func:`ast.parse` subject to line, byte, and node complexity caps.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from .budgets import DEFAULT_BUDGET

_MUTABLE_DEFAULT_NODES = (
    ast.List,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
)
_MUTABLE_FACTORIES = frozenset({"list", "dict", "set"})


@dataclass(frozen=True)
class ParseResult:
    """Outcome of parsing one Python source string."""

    tree: ast.Module | None
    error_kind: str | None = None  # "syntax" | "limit" | "value"
    error_message: str | None = None
    error_line: int | None = None


def parse_source(
    text: str,
    *,
    max_lines: int = DEFAULT_BUDGET.max_ast_lines,
    max_nodes: int = DEFAULT_BUDGET.max_ast_nodes,
) -> ParseResult:
    """Parse Python source without executing it, enforcing complexity and safety limits."""

    if text.count("\n") + 1 > max_lines:
        return ParseResult(
            None,
            "limit",
            f"Python source exceeds {max_lines} line AST limit",
            None,
        )
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        message = exc.msg or "invalid syntax"
        line = exc.lineno if isinstance(exc.lineno, int) and exc.lineno > 0 else None
        return ParseResult(None, "syntax", message, line)
    except ValueError as exc:
        return ParseResult(None, "value", str(exc) or "invalid source value", None)
    except (RecursionError, MemoryError):
        return ParseResult(None, "limit", "parser nesting or size limit exceeded", None)

    node_count = 0
    for _ in ast.walk(tree):
        node_count += 1
        if node_count > max_nodes:
            return ParseResult(
                None,
                "limit",
                f"Python AST exceeds {max_nodes} node complexity limit",
                None,
            )
    return ParseResult(tree, None, None, None)


def _function_nodes(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _is_mutable_default(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, _MUTABLE_DEFAULT_NODES):
        return True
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
    """Return top-level function, async function, class and constant names mapped to line numbers."""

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
class FunctionSignature:
    """Normalized function/method signature for API compatibility & diff claims."""

    name: str
    is_async: bool
    pos_params: tuple[str, ...]
    required_pos: int
    kwonly_params: tuple[str, ...]
    required_kwonly: tuple[str, ...]
    has_vararg: bool
    has_kwarg: bool
    decorators: tuple[str, ...]
    returns: str | None
    line: int

    def normalized(self) -> tuple[object, ...]:
        return (
            self.is_async,
            self.pos_params,
            self.required_pos,
            self.kwonly_params,
            self.required_kwonly,
            self.has_vararg,
            self.has_kwarg,
            self.returns,
        )


def _unparse_opt(node: ast.expr | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:
        return None


def _build_signature(qualname: str, node: ast.FunctionDef | ast.AsyncFunctionDef) -> FunctionSignature:
    args = node.args
    positional = [arg.arg for arg in [*args.posonlyargs, *args.args]]
    req_pos = len(positional) - len(args.defaults)
    kwonly = [arg.arg for arg in args.kwonlyargs]
    req_kw = tuple(
        arg.arg
        for arg, default in zip(args.kwonlyargs, args.kw_defaults)
        if default is None
    )
    decorators = tuple(filter(None, (_unparse_opt(d) for d in node.decorator_list)))
    return FunctionSignature(
        name=qualname,
        is_async=isinstance(node, ast.AsyncFunctionDef),
        pos_params=tuple(positional),
        required_pos=max(0, req_pos),
        kwonly_params=tuple(kwonly),
        required_kwonly=req_kw,
        has_vararg=args.vararg is not None,
        has_kwarg=args.kwarg is not None,
        decorators=decorators,
        returns=_unparse_opt(node.returns),
        line=node.lineno,
    )


def function_signatures(tree: ast.Module) -> dict[str, FunctionSignature]:
    """Extract normalized signatures for top-level functions and class methods."""

    sigs: dict[str, FunctionSignature] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sigs[node.name] = _build_signature(node.name, node)
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{node.name}.{child.name}"
                    sigs[qual] = _build_signature(qual, child)
    return sigs


def check_python_api_compatibility(
    old_tree: ast.Module,
    new_tree: ast.Module,
) -> list[str]:
    """Compare public (non-underscore) module symbols & signatures for breaking changes."""

    old_syms = {k: v for k, v in defined_symbols(old_tree).items() if not k.startswith("_")}
    new_syms = {k: v for k, v in defined_symbols(new_tree).items() if not k.startswith("_")}
    issues: list[str] = []

    for removed in sorted(set(old_syms) - set(new_syms)):
        issues.append(f"public symbol '{removed}' was removed")

    old_sigs = function_signatures(old_tree)
    new_sigs = function_signatures(new_tree)
    for name, old_sig in sorted(old_sigs.items()):
        head_name = name.split(".")[-1]
        if name.startswith("_") or (head_name.startswith("_") and not (head_name.startswith("__") and head_name.endswith("__"))):
            continue
        if name not in new_sigs:
            if "." in name and name.split(".", 1)[0] in new_syms:
                issues.append(f"public method '{name}' was removed")
            continue
        new_sig = new_sigs[name]
        if old_sig.is_async != new_sig.is_async:
            issues.append(f"function '{name}' changed sync/async kind")
        if new_sig.required_pos > old_sig.required_pos:
            issues.append(
                f"function '{name}' increased required positional parameters "
                f"({old_sig.required_pos} -> {new_sig.required_pos})"
            )
        new_req_kw = set(new_sig.required_kwonly) - set(old_sig.required_kwonly)
        if new_req_kw:
            issues.append(
                f"function '{name}' added required keyword-only parameter(s): "
                + ", ".join(sorted(new_req_kw))
            )
    return issues


@dataclass(frozen=True)
class ImportRef:
    """One import statement found in a Python module."""

    module: str  # absolute module or package for relative imports; "" for `from . import x`
    names: tuple[str, ...]
    level: int
    line: int
    aliases: tuple[tuple[str, str | None], ...] = ()


def import_references(tree: ast.Module) -> list[ImportRef]:
    """Return every ``import`` / ``from ... import`` reference in source order."""

    refs: list[ImportRef] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.append(
                    ImportRef(
                        alias.name,
                        (),
                        0,
                        node.lineno,
                        ((alias.name, alias.asname),),
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            refs.append(
                ImportRef(
                    node.module or "",
                    tuple(alias.name for alias in node.names),
                    node.level or 0,
                    node.lineno,
                    tuple((alias.name, alias.asname) for alias in node.names),
                )
            )
    refs.sort(key=lambda ref: (ref.line, ref.module, ref.level, ref.names))
    return refs


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        if prefix is not None:
            return f"{prefix}.{node.attr}"
    return None


def _kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_const_bool(node: ast.expr | None, expected: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is expected


def _is_safe_yaml_loader(node: ast.expr | None) -> bool:
    if node is None:
        return False
    dotted = _dotted_name(node) or ""
    return dotted.endswith(("SafeLoader", "CSafeLoader"))


def python_security_hits(tree: ast.Module) -> list[tuple[str, str, int]]:
    """Inspect Python AST nodes for SEC001/SEC002 constructs without matching strings/comments.

    Returns ``(rule_id, message, line)`` triples.
    """

    hits: list[tuple[str, str, int]] = []
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"

    def resolve_dotted(name: str | None) -> str | None:
        if not name:
            return None
        parts = name.split(".")
        head = parts[0]
        if head in aliases:
            return ".".join([aliases[head], *parts[1:]])
        return name

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            resolved = resolve_dotted(dotted)
            line = getattr(node, "lineno", None) or 1

            # SEC001 checks (actual call expressions only, ignoring method calls like model.eval())
            if resolved in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                hits.append(("SEC001", "dynamic code evaluation added (eval/exec call)", line))
                continue
            if resolved in {"child_process.exec", "child_process.execSync"}:
                hits.append(("SEC001", "shell command execution added (child_process.exec)", line))
                continue
            if resolved == "yaml.load":
                loader_kw = _kwarg(node, "Loader")
                second_arg = node.args[1] if len(node.args) >= 2 else None
                if not (_is_safe_yaml_loader(loader_kw) or _is_safe_yaml_loader(second_arg)):
                    hits.append(("SEC001", "unsafe YAML load added (yaml.load without SafeLoader)", line))
                    continue
            if resolved in {
                "pickle.load",
                "pickle.loads",
                "cPickle.load",
                "cPickle.loads",
                "dill.load",
                "dill.loads",
                "marshal.load",
                "marshal.loads",
            }:
                hits.append(("SEC001", "unsafe deserialization added (pickle/marshal/dill load)", line))
                continue
            if resolved in {"os.system", "os.popen"}:
                hits.append(("SEC001", "shell command execution added (os.system/os.popen)", line))
                continue
            if resolved in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
            }:
                if _is_const_bool(_kwarg(node, "shell"), True):
                    hits.append(("SEC001", "shell command execution added (subprocess with shell=True)", line))
                    continue

            # SEC002 checks (actual calls/contexts disabling TLS verification)
            if _is_const_bool(_kwarg(node, "verify"), False):
                hits.append(("SEC002", "certificate verification disabled (requests verify flag) added", line))
                continue
            if resolved == "ssl._create_unverified_context":
                hits.append(("SEC002", "unverified SSL context created added", line))
                continue

        elif isinstance(node, ast.Attribute):
            resolved_attr = resolve_dotted(_dotted_name(node))
            line = getattr(node, "lineno", None) or 1
            if resolved_attr == "ssl.CERT_NONE":
                hits.append(("SEC002", "TLS certificate verification disabled (unverified SSL context mode) added", line))
        elif isinstance(node, ast.Assign):
            line = getattr(node, "lineno", None) or 1
            if _is_const_bool(node.value, False):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == "check_hostname":
                        hits.append(("SEC002", "hostname verification disabled (Python SSL context) added", line))
                    elif isinstance(target, ast.Attribute) and target.attr == "verify_mode":
                        pass
            elif _dotted_name(node.value) in {"ssl.CERT_NONE", "CERT_NONE"} and resolve_dotted(_dotted_name(node.value)) == "ssl.CERT_NONE":
                pass

    hits.sort(key=lambda item: (item[2], item[0], item[1]))
    # Deduplicate same rule/line combinations cleanly
    seen: set[tuple[str, int]] = set()
    unique: list[tuple[str, str, int]] = []
    for rule_id, msg, line in hits:
        if (rule_id, line) in seen:
            continue
        seen.add((rule_id, line))
        unique.append((rule_id, msg, line))
    return unique


def summarize_ast_structures(tree: ast.Module) -> dict[str, object]:
    """Summarize functions, classes, decorators, async defs, nested defs, and exception handlers."""

    nested = 0
    bare_except = 0
    decorators = 0
    async_defs = 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorators += len(node.decorator_list)
            if isinstance(node, ast.AsyncFunctionDef):
                async_defs += 1
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            bare_except += 1

    top_funcs = {
        node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for fn in _function_nodes(tree):
        if fn not in top_funcs:
            # Includes class methods and nested defs cleanly
            nested += 1

    return {
        "top_level_symbols": len(defined_symbols(tree)),
        "signatures": len(function_signatures(tree)),
        "async_functions": async_defs,
        "decorators": decorators,
        "nested_or_method_defs": nested,
        "bare_except_handlers": bare_except,
        "imports": len(import_references(tree)),
    }
