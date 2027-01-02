"""Deterministic repository symbol map, reverse-import index, and bounded query/render helpers."""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from . import __version__, astpy
from .budgets import BudgetTracker
from .cache import VerificationCache
from .config import Config
from .depgraph import build_graph
from .gitio import list_repo_files
from .lang_parsers import analyze_syntax, detect_language
from .paths import is_code_path, is_excluded, posix, repo_path, safe_read_bytes
from .render import _md_table_code, _md_text
from .textsafe import clean_inline

SYMBOL_MAP_ANALYZER_NAME = "symbol_map"
SYMBOL_MAP_ANALYZER_VERSION = "symbol-map-v1"
_PYTHON_BACKEND = "python-stdlib-ast"
_MAX_SIGNATURE_CHARS = 240
_BASE_QUERY_TOKENS = 8


@dataclass(frozen=True)
class SymbolEntry:
    """Single symbol declaration extracted from a repository source file."""

    name: str
    qualified_name: str
    kind: str
    path: str
    line: int
    signature: str
    exported: bool | None
    language: str
    backend: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "qualified_name": self.qualified_name,
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "signature": self.signature,
            "exported": self.exported,
            "language": self.language,
            "backend": self.backend,
        }


@dataclass(frozen=True)
class SymbolMap:
    """Deterministic repository-wide symbol, import, and reverse-dependent index."""

    root: str
    total_files: int
    indexed_files: int
    symbols: tuple[SymbolEntry, ...]
    imports_by_file: dict[str, tuple[str, ...]]
    dependents_by_file: dict[str, tuple[str, ...]]
    backends: dict[str, int]
    cache_hits: int
    cache_misses: int
    coverage_complete: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "total_files": self.total_files,
            "indexed_files": self.indexed_files,
            "symbols": [sym.to_dict() for sym in self.symbols],
            "imports_by_file": {
                path: list(mods) for path, mods in sorted(self.imports_by_file.items())
            },
            "dependents_by_file": {
                path: list(deps) for path, deps in sorted(self.dependents_by_file.items())
            },
            "backends": dict(sorted(self.backends.items())),
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "coverage_complete": self.coverage_complete,
        }


def _normalize_rel_path(path: str) -> str:
    normalized = posix(path.strip())
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _unparse_expr(node: ast.expr | None) -> str:
    if node is None:
        return ""
    try:
        return clean_inline(ast.unparse(node))
    except Exception:
        return "..."


def _format_python_arg(
    arg: ast.arg,
    default: ast.expr | None = None,
    *,
    prefix: str = "",
) -> str:
    text = f"{prefix}{arg.arg}"
    if arg.annotation is not None:
        ann = _unparse_expr(arg.annotation)
        if ann:
            text += f": {ann}"
    if default is not None:
        default_text = _unparse_expr(default)
        if default_text:
            text += f" = {default_text}"
    return text


def _format_python_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = node.args
    positional = [*args.posonlyargs, *args.args]
    default_offset = len(positional) - len(args.defaults)
    parts: list[str] = []
    for index, arg in enumerate(positional):
        default_node = (
            args.defaults[index - default_offset] if index >= default_offset else None
        )
        parts.append(_format_python_arg(arg, default_node))
        if args.posonlyargs and index == len(args.posonlyargs) - 1:
            parts.append("/")
    if args.vararg is not None:
        parts.append(_format_python_arg(args.vararg, prefix="*"))
    elif args.kwonlyargs:
        parts.append("*")
    for arg, default_node in zip(args.kwonlyargs, args.kw_defaults):
        parts.append(_format_python_arg(arg, default_node))
    if args.kwarg is not None:
        parts.append(_format_python_arg(args.kwarg, prefix="**"))
    sig = f"({', '.join(parts)})"
    if node.returns is not None:
        ret = _unparse_expr(node.returns)
        if ret:
            sig += f" -> {ret}"
    sig = clean_inline(sig)
    if len(sig) > _MAX_SIGNATURE_CHARS:
        return sig[: _MAX_SIGNATURE_CHARS - 3] + "..."
    return sig


def _is_python_exported(name: str, parent: str | None, parent_exported: bool) -> bool:
    if not parent_exported:
        return False
    if parent is not None and name.startswith("__") and name.endswith("__"):
        return True
    return not name.startswith("_")


def _extract_python_file(
    rel: str,
    text: str,
    tracker: BudgetTracker,
) -> tuple[bool, list[SymbolEntry], tuple[str, ...]]:
    parsed = astpy.parse_source(
        text,
        max_lines=tracker.budget.max_ast_lines,
        max_nodes=tracker.budget.max_ast_nodes,
    )
    if parsed.tree is None:
        if parsed.error_kind == "limit":
            tracker.record_event(
                resource="python_ast",
                scope=rel,
                limit=tracker.budget.max_ast_nodes,
                actual=tracker.budget.max_ast_nodes + 1,
                detail=parsed.error_message or "Python AST budget exceeded",
            )
        return False, [], ()

    symbols: list[SymbolEntry] = []
    seen: set[tuple[str, str, int]] = set()
    type_alias_cls = getattr(ast, "TypeAlias", None)

    def add_entry(
        *,
        name: str,
        kind: str,
        line: int,
        signature: str,
        exported: bool,
        parent: str | None,
    ) -> None:
        qualified = f"{parent}.{name}" if parent else name
        key = (qualified, kind, line)
        if key in seen:
            return
        seen.add(key)
        symbols.append(
            SymbolEntry(
                name=name,
                qualified_name=qualified,
                kind=kind,
                path=rel,
                line=line,
                signature=signature,
                exported=exported,
                language="python",
                backend=_PYTHON_BACKEND,
            )
        )

    def walk_body(
        stmts: list[ast.stmt],
        *,
        parent: str | None,
        parent_exported: bool,
    ) -> None:
        seen_vars: set[str] = set()
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_async = isinstance(node, ast.AsyncFunctionDef)
                kind = (
                    "method"
                    if parent is not None
                    else ("async_function" if is_async else "function")
                )
                add_entry(
                    name=node.name,
                    kind=kind,
                    line=node.lineno,
                    signature=_format_python_signature(node),
                    exported=_is_python_exported(node.name, parent, parent_exported),
                    parent=parent,
                )
            elif isinstance(node, ast.ClassDef):
                cls_exported = _is_python_exported(node.name, parent, parent_exported)
                add_entry(
                    name=node.name,
                    kind="class",
                    line=node.lineno,
                    signature="",
                    exported=cls_exported,
                    parent=parent,
                )
                cls_qual = f"{parent}.{node.name}" if parent else node.name
                walk_body(node.body, parent=cls_qual, parent_exported=cls_exported)
            elif parent is None and isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id not in seen_vars:
                        seen_vars.add(target.id)
                        var_kind = (
                            "constant"
                            if target.id.isupper() and any(ch.isalpha() for ch in target.id)
                            else "variable"
                        )
                        add_entry(
                            name=target.id,
                            kind=var_kind,
                            line=node.lineno,
                            signature="",
                            exported=not target.id.startswith("_"),
                            parent=None,
                        )
            elif (
                parent is None
                and isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id not in seen_vars
            ):
                seen_vars.add(node.target.id)
                name = node.target.id
                var_kind = (
                    "constant"
                    if name.isupper() and any(ch.isalpha() for ch in name)
                    else "variable"
                )
                add_entry(
                    name=name,
                    kind=var_kind,
                    line=node.lineno,
                    signature="",
                    exported=not name.startswith("_"),
                    parent=None,
                )
            elif (
                parent is None
                and type_alias_cls is not None
                and isinstance(node, type_alias_cls)
                and isinstance(node.name, ast.Name)
            ):
                add_entry(
                    name=node.name.id,
                    kind="type",
                    line=node.lineno,
                    signature="",
                    exported=not node.name.id.startswith("_"),
                    parent=None,
                )

    walk_body(parsed.tree.body, parent=None, parent_exported=True)

    imports_set: set[str] = set()
    for ref in astpy.import_references(parsed.tree):
        if ref.level > 0:
            dots = "." * ref.level
            if ref.module:
                imports_set.add(f"{dots}{ref.module}")
            else:
                for imp_name in ref.names:
                    imports_set.add(f"{dots}{imp_name}")
        elif ref.module:
            imports_set.add(ref.module)

    return True, symbols, tuple(sorted(imports_set))


def _extract_non_python_file(
    rel: str,
    text: str,
) -> tuple[bool, str, list[SymbolEntry], tuple[str, ...]]:
    syn = analyze_syntax(rel, text)
    if not syn.supported:
        return False, syn.parser_backend, [], ()
    symbols: list[SymbolEntry] = []
    seen: set[tuple[str, str, int]] = set()
    for sym in syn.symbols:
        qualified = f"{sym.parent}.{sym.name}" if sym.parent else sym.name
        key = (qualified, sym.kind, sym.line)
        if key in seen:
            continue
        seen.add(key)
        symbols.append(
            SymbolEntry(
                name=sym.name,
                qualified_name=qualified,
                kind=sym.kind,
                path=rel,
                line=sym.line,
                signature=clean_inline(sym.signature),
                exported=sym.exported,
                language=syn.language,
                backend=syn.parser_backend,
            )
        )
    imports = tuple(sorted({clean_inline(imp.module) for imp in syn.imports if imp.module}))
    return True, syn.parser_backend, symbols, imports


def _serialize_cached_file(
    backend: str,
    symbols: list[SymbolEntry],
    imports: tuple[str, ...],
) -> dict[str, object]:
    return {
        "backend": backend,
        "imports": list(imports),
        "symbols": [sym.to_dict() for sym in symbols],
    }


def _deserialize_cached_file(
    rel: str,
    payload: dict[str, object],
) -> tuple[str, list[SymbolEntry], tuple[str, ...]] | None:
    backend = payload.get("backend")
    raw_imports = payload.get("imports")
    raw_symbols = payload.get("symbols")
    if (
        not isinstance(backend, str)
        or not backend
        or not isinstance(raw_imports, list)
        or not isinstance(raw_symbols, list)
    ):
        return None
    if any(not isinstance(item, str) for item in raw_imports):
        return None
    symbols: list[SymbolEntry] = []
    for item in raw_symbols:
        if not isinstance(item, dict):
            return None
        name = item.get("name")
        qualified_name = item.get("qualified_name")
        kind = item.get("kind")
        line = item.get("line")
        signature = item.get("signature")
        exported = item.get("exported")
        language = item.get("language")
        entry_backend = item.get("backend")
        if (
            not isinstance(name, str)
            or not isinstance(qualified_name, str)
            or not isinstance(kind, str)
            or isinstance(line, bool)
            or not isinstance(line, int)
            or not isinstance(signature, str)
            or (exported is not None and not isinstance(exported, bool))
            or not isinstance(language, str)
            or not isinstance(entry_backend, str)
        ):
            return None
        symbols.append(
            SymbolEntry(
                name=name,
                qualified_name=qualified_name,
                kind=kind,
                path=rel,
                line=line,
                signature=signature,
                exported=exported,
                language=language,
                backend=entry_backend,
            )
        )
    return backend, symbols, tuple(sorted(set(raw_imports)))


def build_symbol_map(
    root: Path,
    *,
    config: Config | None = None,
    budget: BudgetTracker | None = None,
    cache: VerificationCache | None = None,
    include_paths: set[str] | None = None,
) -> SymbolMap:
    """Build a deterministic symbol, import, and reverse-dependent map for ``root``."""

    cfg = config or Config()
    tracker = budget if budget is not None else BudgetTracker()
    repo_files = sorted({posix(p) for p in list_repo_files(root)})
    code_files = [
        p for p in repo_files if is_code_path(p) and not is_excluded(p, cfg.exclude)
    ]
    if include_paths is not None:
        allowed_set = {_normalize_rel_path(p) for p in include_paths}
        target_files = [p for p in code_files if p in allowed_set]
    else:
        target_files = code_files

    total_files = len(target_files)
    indexed_files = 0
    all_symbols: list[SymbolEntry] = []
    imports_by_file: dict[str, tuple[str, ...]] = {}
    backends: dict[str, int] = {}
    cache_hits = 0
    cache_misses = 0

    for rel in target_files:
        target = repo_path(root, rel)
        if target is None:
            continue
        try:
            st = os.stat(target, follow_symlinks=True)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        size = st.st_size
        if not tracker.admit_file(rel, size):
            if size > tracker.budget.max_file_bytes:
                continue
            break

        data = safe_read_bytes(root, rel, max_bytes=tracker.budget.max_file_bytes)
        if data is None or b"\0" in data[:8000]:
            continue

        file_sha = hashlib.sha256(data).hexdigest()
        parsed_from_cache: tuple[str, list[SymbolEntry], tuple[str, ...]] | None = None
        if cache is not None:
            cached_raw = cache.get(
                analyzer_name=SYMBOL_MAP_ANALYZER_NAME,
                analyzer_version=SYMBOL_MAP_ANALYZER_VERSION,
                rel_path=rel,
                file_sha256=file_sha,
            )
            if isinstance(cached_raw, dict):
                parsed_from_cache = _deserialize_cached_file(rel, cached_raw)
                if parsed_from_cache is not None:
                    cache_hits += 1
                else:
                    cache_misses += 1
            else:
                cache_misses += 1

        if parsed_from_cache is not None:
            backend, file_symbols, file_imports = parsed_from_cache
            supported = True
        else:
            text = data.decode("utf-8", errors="replace")
            lang = detect_language(rel)
            if lang == "python":
                supported, file_symbols, file_imports = _extract_python_file(
                    rel, text, tracker
                )
                backend = _PYTHON_BACKEND
            else:
                supported, backend, file_symbols, file_imports = _extract_non_python_file(
                    rel, text
                )
            if supported and cache is not None:
                cache.put(
                    analyzer_name=SYMBOL_MAP_ANALYZER_NAME,
                    analyzer_version=SYMBOL_MAP_ANALYZER_VERSION,
                    rel_path=rel,
                    file_sha256=file_sha,
                    value=_serialize_cached_file(backend, file_symbols, file_imports),
                )

        if not supported:
            continue

        indexed_files += 1
        backends[backend] = backends.get(backend, 0) + 1
        all_symbols.extend(file_symbols)
        if file_imports:
            imports_by_file[rel] = file_imports

    if cache is not None and cache.enabled:
        cache.save()

    dependents_by_file: dict[str, tuple[str, ...]] = {}
    if target_files:
        graph = build_graph(
            root,
            repo_files,
            exclude=cfg.exclude,
            max_files=tracker.budget.max_graph_files,
            max_edges=tracker.budget.max_graph_edges,
        )
        if graph.truncated:
            tracker.record_event(
                resource="graph_truncation",
                scope="depgraph",
                limit=tracker.budget.max_graph_files,
                actual=len(graph.nodes),
                detail="import graph truncated at budget limit",
            )
        target_set = set(target_files)
        for node in sorted(target_set & graph.node_set):
            deps = tuple(graph.direct_dependents(node))
            if deps:
                dependents_by_file[node] = deps

    all_symbols.sort(key=lambda s: (s.path, s.line, s.qualified_name, s.kind))

    return SymbolMap(
        root=str(root),
        total_files=total_files,
        indexed_files=indexed_files,
        symbols=tuple(all_symbols),
        imports_by_file=dict(sorted(imports_by_file.items())),
        dependents_by_file=dict(sorted(dependents_by_file.items())),
        backends=dict(sorted(backends.items())),
        cache_hits=cache_hits,
        cache_misses=cache_misses,
        coverage_complete=tracker.coverage_complete,
    )


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return (len(text) + 3) // 4


def _symbol_token_cost(sym: SymbolEntry) -> int:
    line = (
        f"{sym.path}:{sym.line} {sym.kind} "
        f"{sym.qualified_name}{sym.signature} [{sym.language}]"
    )
    return max(1, _estimate_tokens(line))


def _matches_symbol(entry: SymbolEntry, query: str) -> bool:
    q = query.strip()
    if not q:
        return True
    q_low = q.casefold()
    name_low = entry.name.casefold()
    qual_low = entry.qualified_name.casefold()
    if any(ch in q for ch in "*?["):
        return fnmatch.fnmatchcase(name_low, q_low) or fnmatch.fnmatchcase(qual_low, q_low)
    return q_low in name_low or q_low in qual_low


def _matches_path(rel_path: str, query: str) -> bool:
    q = _normalize_rel_path(query)
    if not q:
        return True
    if any(ch in q for ch in "*?["):
        return fnmatch.fnmatch(rel_path, q)
    prefix = q.rstrip("/")
    return rel_path == prefix or rel_path.startswith(prefix + "/")


def query_symbol_map(
    sym_map: SymbolMap,
    *,
    symbol: str | None = None,
    path: str | None = None,
    limit: int | None = None,
    max_tokens: int | None = None,
) -> dict[str, object]:
    """Filter and bound a :class:`SymbolMap` by symbol, path, count limit, or token budget."""

    if limit is not None and (isinstance(limit, bool) or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    if max_tokens is not None and (isinstance(max_tokens, bool) or max_tokens < 1):
        raise ValueError("max_tokens must be a positive integer")

    matched = [
        entry
        for entry in sym_map.symbols
        if (symbol is None or _matches_symbol(entry, symbol))
        and (path is None or _matches_path(entry.path, path))
    ]
    matched.sort(key=lambda s: (s.path, s.line, s.qualified_name, s.kind))

    truncated = False
    selected = list(matched)
    if limit is not None and len(selected) > limit:
        selected = selected[:limit]
        truncated = True

    if max_tokens is not None:
        used = _BASE_QUERY_TOKENS if selected else 0
        if used > max_tokens:
            if selected:
                truncated = True
            selected = []
            used = 0
        else:
            bounded: list[SymbolEntry] = []
            for entry in selected:
                cost = _symbol_token_cost(entry)
                if used + cost > max_tokens:
                    truncated = True
                    break
                bounded.append(entry)
                used += cost
            selected = bounded
        estimated_tokens = used
    else:
        estimated_tokens = (_BASE_QUERY_TOKENS if selected else 0) + sum(
            _symbol_token_cost(entry) for entry in selected
        )

    selected_paths = {entry.path for entry in selected}
    if symbol is not None:
        allowed_file_keys: set[str] | None = selected_paths
    elif path is not None:
        allowed_file_keys = {
            p
            for p in (*sym_map.imports_by_file.keys(), *sym_map.dependents_by_file.keys())
            if _matches_path(p, path)
        }
        if truncated:
            allowed_file_keys &= selected_paths
    elif truncated:
        allowed_file_keys = selected_paths
    else:
        allowed_file_keys = None

    imports_out = {
        file_path: list(mods)
        for file_path, mods in sorted(sym_map.imports_by_file.items())
        if allowed_file_keys is None or file_path in allowed_file_keys
    }
    dependents_out = {
        file_path: list(deps)
        for file_path, deps in sorted(sym_map.dependents_by_file.items())
        if allowed_file_keys is None or file_path in allowed_file_keys
    }

    return {
        "root": sym_map.root,
        "total_files": sym_map.total_files,
        "indexed_files": sym_map.indexed_files,
        "total_symbols": len(sym_map.symbols),
        "matched_symbols": len(matched),
        "returned_symbols": len(selected),
        "truncated": truncated,
        "estimated_tokens": estimated_tokens,
        "coverage_complete": sym_map.coverage_complete,
        "cache_hits": sym_map.cache_hits,
        "cache_misses": sym_map.cache_misses,
        "backends": dict(sorted(sym_map.backends.items())),
        "query": {
            "symbol": symbol,
            "path": path,
            "limit": limit,
            "max_tokens": max_tokens,
        },
        "symbols": [sym.to_dict() for sym in selected],
        "imports_by_file": imports_out,
        "dependents_by_file": dependents_out,
    }


@dataclass(frozen=True)
class _RenderView:
    root: str
    total_files: int
    indexed_files: int
    total_symbols: int
    matched_symbols: int
    truncated: bool
    coverage_complete: bool
    symbols: list[dict[str, object]]
    backends: dict[str, object]
    imports_by_file: dict[str, object]
    dependents_by_file: dict[str, object]
    has_cache: bool
    cache_hits: int
    cache_misses: int


def _prepare_render_view(payload: dict[str, object]) -> _RenderView:
    raw_symbols = payload.get("symbols")
    symbols = [item for item in raw_symbols if isinstance(item, dict)] if isinstance(raw_symbols, list) else []
    backends = payload.get("backends") if isinstance(payload.get("backends"), dict) else {}
    imports_by_file = (
        payload.get("imports_by_file") if isinstance(payload.get("imports_by_file"), dict) else {}
    )
    dependents_by_file = (
        payload.get("dependents_by_file")
        if isinstance(payload.get("dependents_by_file"), dict)
        else {}
    )
    return _RenderView(
        root=str(payload.get("root", "") or ""),
        total_files=int(payload.get("total_files", 0) or 0),
        indexed_files=int(payload.get("indexed_files", 0) or 0),
        total_symbols=int(payload.get("total_symbols", len(symbols)) or 0),
        matched_symbols=int(payload.get("matched_symbols", len(symbols)) or 0),
        truncated=bool(payload.get("truncated", False)),
        coverage_complete=bool(payload.get("coverage_complete", True)),
        symbols=symbols,
        backends=backends,
        imports_by_file=imports_by_file,
        dependents_by_file=dependents_by_file,
        has_cache="cache_hits" in payload or "cache_misses" in payload,
        cache_hits=int(payload.get("cache_hits", 0) or 0),
        cache_misses=int(payload.get("cache_misses", 0) or 0),
    )


def _render_text(payload: dict[str, object]) -> str:
    view = _prepare_render_view(payload)
    root_val = clean_inline(view.root)
    shown = len(view.symbols)
    count_suffix = (
        f" ({view.matched_symbols} matched, {view.total_symbols} total)"
        if view.matched_symbols != shown or view.total_symbols != shown
        else ""
    )
    trunc_suffix = " [truncated]" if view.truncated else ""
    lines: list[str] = [
        f"ctxproof v{__version__} \u00b7 symbol map",
        "",
        f"  Root      {root_val or '(unknown)'}",
        f"  Files     {view.indexed_files}/{view.total_files} indexed",
        f"  Symbols   {shown} shown{count_suffix}{trunc_suffix}",
        f"  Coverage  {'complete' if view.coverage_complete else 'INCOMPLETE (resource budget limit reached)'}",
    ]
    if view.backends:
        backend_str = ", ".join(
            f"{clean_inline(k)}: {v}" for k, v in sorted(view.backends.items())
        )
        lines.append(f"  Backends  {backend_str}")
    if view.has_cache:
        lines.append(f"  Cache     {view.cache_hits} hit(s), {view.cache_misses} miss(es)")
    lines.append("")
    lines.append(f"Symbols ({shown})")
    if not view.symbols:
        lines.append("  (none)")
    else:
        for item in view.symbols:
            path_s = clean_inline(item.get("path", ""))
            line_no = item.get("line", 0)
            kind_s = clean_inline(item.get("kind", "symbol"))
            qname_s = clean_inline(item.get("qualified_name") or item.get("name", ""))
            sig_s = clean_inline(item.get("signature", ""))
            lang_s = clean_inline(item.get("language", ""))
            exported_val = item.get("exported")
            exp_s = (
                "exported"
                if exported_val is True
                else ("private" if exported_val is False else "unspecified")
            )
            loc = f"{path_s}:{line_no}" if line_no else path_s
            lines.append(f"  {loc}  {kind_s}  {qname_s}{sig_s}  [{lang_s}, {exp_s}]")
    lines.append("")
    for heading, mapping, arrow in (
        ("Dependents", view.dependents_by_file, "<-"),
        ("Imports", view.imports_by_file, "->"),
    ):
        if not mapping:
            continue
        lines.append(f"{heading} ({len(mapping)})")
        for fpath, vals in sorted(mapping.items()):
            val_str = (
                ", ".join(clean_inline(v) for v in vals)
                if isinstance(vals, (list, tuple))
                else clean_inline(vals)
            )
            lines.append(f"  {clean_inline(fpath)} {arrow} {val_str}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_markdown(payload: dict[str, object]) -> str:
    view = _prepare_render_view(payload)
    shown = len(view.symbols)
    coverage_label = "complete" if view.coverage_complete else "incomplete"
    trunc_note = " \u00b7 **Truncated:** `true`" if view.truncated else ""

    lines: list[str] = [
        "# ctxproof symbol map",
        "",
        f"**Files:** `{view.indexed_files}/{view.total_files}` \u00b7 **Symbols:** `{shown}` "
        f"\u00b7 **Coverage:** `{coverage_label}`{trunc_note}",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Root | {_md_table_code(view.root)} |",
        f"| Files indexed | {view.indexed_files} / {view.total_files} |",
        f"| Symbols shown | {shown} (matched {view.matched_symbols}, total {view.total_symbols}) |",
        f"| Coverage | {coverage_label} |",
    ]
    if view.backends:
        backend_str = ", ".join(
            f"{_md_table_code(k)}: {v}" for k, v in sorted(view.backends.items())
        )
        lines.append(f"| Backends | {backend_str} |")
    if view.has_cache:
        lines.append(f"| Cache | {view.cache_hits} hit(s), {view.cache_misses} miss(es) |")

    lines.extend(["", "## Symbols", ""])
    if not view.symbols:
        lines.append("No matching symbols.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Location | Symbol | Kind | Signature | Language | Exported |",
                "|---|---|---|---|---|---|",
            ]
        )
        for item in view.symbols:
            path_s = clean_inline(item.get("path", ""))
            line_no = item.get("line", 0)
            loc = f"{path_s}:{line_no}" if line_no else path_s
            qname_s = item.get("qualified_name") or item.get("name", "")
            kind_s = item.get("kind", "symbol")
            sig_raw = clean_inline(item.get("signature", ""))
            sig_cell = _md_table_code(sig_raw) if sig_raw else "-"
            lang_s = item.get("language", "")
            exported_val = item.get("exported")
            exp_s = (
                "yes"
                if exported_val is True
                else ("no" if exported_val is False else "-")
            )
            lines.append(
                f"| {_md_table_code(loc)} | {_md_table_code(qname_s)} "
                f"| {_md_text(kind_s)} | {sig_cell} | {_md_text(lang_s)} | {exp_s} |"
            )
        lines.append("")

    for heading, mapping in (
        ("Reverse Dependents", view.dependents_by_file),
        ("Imports", view.imports_by_file),
    ):
        if not mapping:
            continue
        lines.extend([f"## {heading}", ""])
        for fpath, vals in sorted(mapping.items()):
            if isinstance(vals, (list, tuple)):
                val_cell = ", ".join(_md_table_code(v) for v in vals)
            else:
                val_cell = _md_table_code(vals)
            lines.append(f"- {_md_table_code(fpath)}: {val_cell}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_symbol_map(payload: dict[str, object], fmt: str = "text") -> str:
    """Render a symbol-map query (or ``SymbolMap.to_dict()``) as text, JSON, or Markdown."""

    if fmt == "text":
        return _render_text(payload)
    if fmt == "json":
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return _render_markdown(payload)
    raise ValueError(f"unknown symbol map output format: {fmt}")
