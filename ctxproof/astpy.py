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


def _expr_names(node: ast.AST) -> set[str]:
    """Return simple variable names read inside an AST expression."""
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            names.add(sub.id)
    return names


def _is_taint_source(node: ast.AST, func_params: set[str]) -> str | None:
    """Identify intraprocedural untrusted input sources (heuristic)."""
    if isinstance(node, ast.Name) and node.id in func_params:
        return f"parameter:{node.id}"
    if isinstance(node, ast.Call):
        dotted = _dotted_name(node.func)
        if dotted in {"input", "os.getenv", "os.environ.get", "request.args.get", "request.form.get"}:
            return dotted
    if isinstance(node, ast.Subscript):
        dotted = _dotted_name(node.value)
        if dotted in {"sys.argv", "os.environ", "request.args", "request.form", "request.json"}:
            return dotted
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            d = _dotted_name(sub.func)
            if d in {"input", "os.getenv", "os.environ.get"}:
                return d
        elif isinstance(sub, ast.Subscript):
            d = _dotted_name(sub.value)
            if d in {"sys.argv", "os.environ"}:
                return d
    return None


def python_dataflow_hits(tree: ast.Module) -> list[dict[str, object]]:
    """Run intraprocedural taint tracking per function/module (heuristic signal).

    Detects unvalidated parameter or external input variables flowing via
    assignments or string interpolation/concatenation into dangerous sinks such as
    ``eval``, ``exec``, ``os.system``, ``subprocess(..., shell=True)``, or SQL
    ``.execute(...)``. Does not track interprocedural or aliased object fields.
    """
    hits: list[dict[str, object]] = []
    seen: set[tuple[int, str, str]] = set()

    def scan_stmts(stmts: list[ast.stmt], fn_name: str, initial_tainted: dict[str, str]) -> None:
        tainted = dict(initial_tainted)

        def check_call_expr(call: ast.Call, line: int) -> None:
            dotted = _dotted_name(call.func) or ""
            is_danger_sink = dotted in {"eval", "exec", "os.system", "os.popen"} or (
                dotted in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}
                and _is_const_bool(_kwarg(call, "shell"), True)
            )
            is_sql_sink = dotted.endswith(".execute") and bool(call.args) and isinstance(
                call.args[0], (ast.JoinedStr, ast.BinOp)
            )
            if is_danger_sink and call.args:
                arg0 = call.args[0]
                for var in sorted(_expr_names(arg0)):
                    if var in tainted:
                        key = (line, dotted, var)
                        if key not in seen:
                            seen.add(key)
                            hits.append(
                                {
                                    "kind": "intraprocedural_taint",
                                    "function": fn_name,
                                    "source": tainted[var],
                                    "variable": var,
                                    "sink": dotted,
                                    "line": line,
                                }
                            )
            elif is_sql_sink:
                arg0 = call.args[0]
                for var in sorted(_expr_names(arg0)):
                    if var in tainted:
                        key = (line, dotted, var)
                        if key not in seen:
                            seen.add(key)
                            hits.append(
                                {
                                    "kind": "sql_string_interpolation",
                                    "function": fn_name,
                                    "source": tainted[var],
                                    "variable": var,
                                    "sink": dotted,
                                    "line": line,
                                }
                            )

        def walk_block(block: list[ast.stmt]) -> None:
            for stmt in block:
                line = getattr(stmt, "lineno", 1)
                if isinstance(stmt, ast.Assign) and stmt.value is not None:
                    src = _is_taint_source(stmt.value, set())
                    if not src:
                        for dep in sorted(_expr_names(stmt.value)):
                            if dep in tainted:
                                src = tainted[dep]
                                break
                    if src:
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                tainted[tgt.id] = src
                    else:
                        # Clean re-assignment clears simple taint on overwritten var
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name) and isinstance(stmt.value, ast.Constant):
                                tainted.pop(tgt.id, None)
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                    src = _is_taint_source(stmt.value, set())
                    if not src:
                        for dep in sorted(_expr_names(stmt.value)):
                            if dep in tainted:
                                src = tainted[dep]
                                break
                    if src:
                        tainted[stmt.target.id] = src
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        check_call_expr(sub, getattr(sub, "lineno", line))
                for child_list in (
                    getattr(stmt, "body", None),
                    getattr(stmt, "orelse", None),
                    getattr(stmt, "finalbody", None),
                ):
                    if isinstance(child_list, list) and not isinstance(
                        stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                    ):
                        walk_block(child_list)
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers:
                        walk_block(handler.body)

        walk_block(stmts)

    for fn in _function_nodes(tree):
        params = {arg.arg for arg in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
        if fn.args.vararg:
            params.add(fn.args.vararg.arg)
        if fn.args.kwarg:
            params.add(fn.args.kwarg.arg)
        params.discard("self")
        params.discard("cls")
        init = {p: f"parameter:{p}" for p in params}
        scan_stmts(fn.body, fn.name, init)

    scan_stmts(tree.body, "<module>", {})
    hits.sort(key=lambda h: (int(h["line"]), str(h["sink"]), str(h["variable"])))
    return hits


def _is_noop_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr):
        val = stmt.value
        if isinstance(val, ast.Constant) and (val.value is ... or val.value is None or isinstance(val.value, str)):
            return True
    return False


def silent_exception_handlers(tree: ast.Module) -> list[dict[str, object]]:
    """Return bare ``except:`` or ``except Exception:`` handlers whose body only passes."""
    findings: list[dict[str, object]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if not all(_is_noop_stmt(stmt) for stmt in node.body):
            continue
        kind: str | None = None
        if node.type is None:
            kind = "bare_silent_except"
        elif isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}:
            kind = "broad_silent_except"
        if kind is not None:
            findings.append(
                {
                    "kind": kind,
                    "line": node.lineno,
                    "end_line": getattr(node, "end_lineno", node.lineno),
                    "detail": (
                        "bare 'except:' silently discards all exceptions"
                        if kind == "bare_silent_except"
                        else f"broad 'except {node.type.id}:' silently discards errors without handling"
                    ),
                }
            )
    findings.sort(key=lambda item: int(item["line"]))
    return findings


def unreachable_statements(tree: ast.Module) -> list[dict[str, object]]:
    """Return statements placed directly after return/raise/break/continue in the same block."""
    terminators = (ast.Return, ast.Raise, ast.Break, ast.Continue)
    findings: list[dict[str, object]] = []
    seen_lines: set[int] = set()

    def inspect_block(stmts: list[ast.stmt]) -> None:
        terminated_line: int | None = None
        term_kind = ""
        for stmt in stmts:
            if terminated_line is not None:
                if stmt.lineno not in seen_lines:
                    seen_lines.add(stmt.lineno)
                    findings.append(
                        {
                            "line": stmt.lineno,
                            "after_line": terminated_line,
                            "terminator": term_kind,
                            "detail": f"unreachable statement after '{term_kind}' on line {terminated_line}",
                        }
                    )
                continue
            if isinstance(stmt, terminators):
                terminated_line = stmt.lineno
                term_kind = type(stmt).__name__.lower()

    for node in ast.walk(tree):
        for attr in ("body", "orelse", "finalbody"):
            seq = getattr(node, attr, None)
            if isinstance(seq, list) and seq and isinstance(seq[0], ast.stmt):
                inspect_block(seq)
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                if handler.body:
                    inspect_block(handler.body)
    findings.sort(key=lambda item: int(item["line"]))
    return findings


def weak_test_assertions(tree: ast.Module) -> list[dict[str, object]]:
    """Detect tautological assertions or vacuous ``pass``-only test functions in Python AST."""
    findings: list[dict[str, object]] = []
    seen_lines: set[int] = set()

    def record(line: int, kind: str, detail: str) -> None:
        if line not in seen_lines:
            seen_lines.add(line)
            findings.append({"line": line, "kind": kind, "detail": detail})

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            if node.body and all(_is_noop_stmt(stmt) for stmt in node.body):
                record(node.lineno, "empty_test", f"test function '{node.name}' has no assertions or behavior")
        elif isinstance(node, ast.Assert):
            test = node.test
            if isinstance(test, ast.Constant) and bool(test.value):
                record(node.lineno, "constant_assert", f"assert {test.value!r} is always true")
            elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
                op = test.ops[0]
                left, right = test.left, test.comparators[0]
                if isinstance(op, (ast.Eq, ast.Is)) and ast.dump(left) == ast.dump(right):
                    record(node.lineno, "self_comparison", "assertion compares identical expressions")
        elif isinstance(node, ast.Call):
            dotted = _dotted_name(node.func) or ""
            if dotted.endswith(".assertTrue") and len(node.args) == 1:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and bool(a0.value):
                    record(node.lineno, "constant_assert", f"assertTrue({a0.value!r}) is always true")
            elif dotted.endswith(".assertFalse") and len(node.args) == 1:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and a0.value is False:
                    record(node.lineno, "constant_assert", "assertFalse(False) is always true")
            elif dotted.endswith(".assertEqual") and len(node.args) >= 2:
                if ast.dump(node.args[0]) == ast.dump(node.args[1]):
                    record(node.lineno, "self_comparison", "assertEqual compares identical arguments")

    findings.sort(key=lambda item: int(item["line"]))
    return findings


def diff_python_structures(old_tree: ast.Module | None, new_tree: ast.Module | None) -> dict[str, object]:
    """Summarize added, removed, and signature-changed Python symbols cleanly."""
    old_syms = defined_symbols(old_tree) if old_tree else {}
    new_syms = defined_symbols(new_tree) if new_tree else {}
    old_sigs = function_signatures(old_tree) if old_tree else {}
    new_sigs = function_signatures(new_tree) if new_tree else {}
    added = sorted(name for name in new_syms if name not in old_syms)
    removed = sorted(name for name in old_syms if name not in new_syms)
    signature_changed = sorted(
        name for name in old_sigs if name in new_sigs and old_sigs[name].key() != new_sigs[name].key()
    )
    return {
        "added_symbols": added,
        "removed_symbols": removed,
        "signature_changed": signature_changed,
    }
