"""Deterministic import graph and change-impact analysis.

Python imports are extracted with the standard-library AST. JavaScript and
TypeScript imports are extracted with line patterns for relative specifiers
only; bare package imports are intentionally ignored. Other languages appear
as graph nodes without import edges.
"""

from __future__ import annotations

import posixpath
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import __version__, astpy
from .budgets import DEFAULT_BUDGET
from .paths import (
    is_code_path,
    is_doc_path,
    is_excluded,
    is_historical_doc,
    is_test_path,
    safe_read_bytes,
    suffix,
)

IMPACT_SCHEMA_VERSION = 1
READ_LIMIT_BYTES = DEFAULT_BUDGET.max_file_bytes
_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JS_SPEC_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JS_IMPORT_RE = re.compile(
    r"""(?:^|\s)(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]"""
)
_JS_REQUIRE_RE = re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_DYNAMIC_RE = re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_DOC_SKIP_STEMS = frozenset(
    {"index", "main", "init", "__init__", "app", "readme", "setup", "config", "utils", "util"}
)


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    line: int | None = None
    kind: str = "import"

    def to_dict(self) -> dict[str, object]:
        return {"from": self.source, "to": self.target, "line": self.line, "kind": self.kind}


@dataclass
class ImportGraph:
    nodes: list[str]
    edges: list[Edge]
    unparsed: list[str] = field(default_factory=list)
    truncated: bool = False

    def __post_init__(self) -> None:
        self._reverse: dict[str, set[str]] = {}
        for edge in self.edges:
            self._reverse.setdefault(edge.target, set()).add(edge.source)

    @property
    def node_set(self) -> set[str]:
        return set(self.nodes)

    def direct_dependents(self, path: str) -> list[str]:
        return sorted(source for source in self._reverse.get(path, set()) if source != path)

    def distances_from(self, changed: set[str], max_depth: int | None = None) -> dict[str, int]:
        """Return shortest reverse-import distance for non-changed dependents."""

        distances: dict[str, int] = {}
        queue: deque[tuple[str, int]] = deque()
        for path in sorted(changed):
            for source in sorted(self._reverse.get(path, set())):
                if source in changed:
                    continue
                queue.append((source, 1))
        while queue:
            node, distance = queue.popleft()
            if node in distances and distances[node] <= distance:
                continue
            distances[node] = distance
            if max_depth is not None and distance >= max_depth:
                continue
            for parent in sorted(self._reverse.get(node, set())):
                if parent in changed:
                    continue
                if parent not in distances or distances[parent] > distance + 1:
                    queue.append((parent, distance + 1))
        return distances

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "ctxproof",
            "version": __version__,
            "schema": IMPACT_SCHEMA_VERSION,
            "extractors": {
                "python": "ast (standard library)",
                "javascript/typescript": "line patterns (relative specifiers only)",
            },
            "nodes": [
                {"path": path, "language": _language_label(path)} for path in sorted(self.nodes)
            ],
            "edges": [
                edge.to_dict()
                for edge in sorted(
                    self.edges, key=lambda e: (e.source, e.target, e.line or 0, e.kind)
                )
            ],
            "unparsed": sorted(self.unparsed),
        }

    def to_dot(self) -> str:
        lines = ["digraph ctxproof {"]
        for path in sorted(self.nodes):
            lines.append(f'  "{_dot_escape(path)}";')
        for edge in sorted(self.edges, key=lambda e: (e.source, e.target, e.line or 0)):
            lines.append(f'  "{_dot_escape(edge.source)}" -> "{_dot_escape(edge.target)}";')
        lines.append("}")
        return "\n".join(lines) + "\n"


def _dot_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _language_label(path: str) -> str:
    ext = suffix(path)
    if ext in {".py", ".pyi"}:
        return "Python"
    if ext in _JS_EXTENSIONS:
        return "JavaScript/TypeScript"
    return ext or "unknown"


class _Reader:
    """Bounded, containment-checked file reader for graph analysis."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, str | None] = {}

    def read(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        text: str | None = None
        data = safe_read_bytes(self.root, rel, max_bytes=READ_LIMIT_BYTES)
        if data is not None and b"\0" not in data[:8000]:
            text = data.decode("utf-8", errors="replace")
        self._cache[rel] = text
        return text


def _python_module_names(path: str) -> list[str]:
    pure = PurePosixPath(path)
    if pure.suffix not in {".py", ".pyi"}:
        return []
    parts = list(pure.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return []
    names = [".".join(parts)]
    if parts[0] == "src" and len(parts) > 1:
        names.append(".".join(parts[1:]))
    return names


def _module_index(files: list[str]) -> dict[str, list[str]]:
    index: dict[str, list[str]] = {}
    for path in files:
        for name in _python_module_names(path):
            index.setdefault(name, []).append(path)
    for name in index:
        index[name] = sorted(set(index[name]))
    return index


def _resolve_absolute(module: str, index: dict[str, list[str]], source: str) -> list[str]:
    candidates = index.get(module, [])
    if not candidates:
        return []
    # Prefer the candidate in the same source root (for example src/ layout).
    if len(candidates) == 1:
        return list(candidates)
    source_parts = PurePosixPath(source).parts
    prefix = ("src",) if source_parts and source_parts[0] == "src" else ()
    preferred = [c for c in candidates if PurePosixPath(c).parts[: len(prefix)] == prefix]
    return preferred or list(candidates)


def _relative_candidates(directory: str, module: str, extra: str | None = None) -> list[str]:
    parts = [part for part in directory.split("/") if part]
    if module:
        parts.extend(module.split("."))
    if extra:
        parts.append(extra)
    if not parts:
        return []
    base = "/".join(parts)
    return [f"{base}.py", f"{base}.pyi", f"{base}/__init__.py", f"{base}/__init__.pyi"]


def _python_edges(
    path: str,
    text: str,
    index: dict[str, list[str]],
    files_set: set[str],
    unparsed: list[str],
) -> list[Edge]:
    result = astpy.parse_source(text)
    if result.tree is None:
        unparsed.append(path)
        return []
    edges: set[Edge] = set()
    directory = posixpath.dirname(path)

    def add(target: str, line: int) -> None:
        if target != path and target in files_set:
            edges.add(Edge(source=path, target=target, line=line, kind="import"))

    for ref in astpy.import_references(result.tree):
        if ref.level > 0:
            up = ref.level - 1
            base_parts = [part for part in directory.split("/") if part]
            if up > len(base_parts):
                continue
            rel_dir = "/".join(base_parts[: len(base_parts) - up])
            if ref.module:
                for candidate in _relative_candidates(rel_dir, ref.module):
                    if candidate in files_set:
                        add(candidate, ref.line)
                        break
                for name in ref.names:
                    for candidate in _relative_candidates(rel_dir, ref.module, name):
                        if candidate in files_set:
                            add(candidate, ref.line)
                            break
            else:
                for name in ref.names:
                    for candidate in _relative_candidates(rel_dir, name):
                        if candidate in files_set:
                            add(candidate, ref.line)
                            break
        else:
            if not ref.module:
                continue
            resolved = _resolve_absolute(ref.module, index, path)
            for target in resolved:
                add(target, ref.line)
            for name in ref.names:
                for target in _resolve_absolute(f"{ref.module}.{name}", index, path):
                    add(target, ref.line)
    return sorted(edges, key=lambda e: (e.target, e.line or 0, e.source))


def _js_resolve(specifier: str, importer: str, files_set: set[str]) -> str | None:
    if not specifier.startswith(("./", "../")):
        return None
    directory = posixpath.dirname(importer)
    base = posixpath.normpath(posixpath.join(directory, specifier))
    if base == ".." or base.startswith("../") or base.startswith("/"):
        return None
    candidates: list[str] = []
    if suffix(base) in _JS_SPEC_EXTENSIONS:
        candidates.append(base)
    for ext in _JS_SPEC_EXTENSIONS:
        candidates.append(base + ext)
    for ext in _JS_SPEC_EXTENSIONS:
        candidates.append(posixpath.join(base, "index" + ext))
    for candidate in candidates:
        if candidate in files_set:
            return candidate
    return None


def _js_edges(path: str, text: str, files_set: set[str]) -> list[Edge]:
    edges: set[Edge] = set()
    for number, line in enumerate(text.split("\n"), start=1):
        if line.lstrip().startswith("//"):
            continue
        specifiers: list[str] = []
        for pattern in (_JS_IMPORT_RE, _JS_REQUIRE_RE, _JS_DYNAMIC_RE):
            specifiers.extend(match.group(1) for match in pattern.finditer(line))
        for specifier in specifiers:
            target = _js_resolve(specifier, path, files_set)
            if target is not None and target != path:
                edges.add(Edge(source=path, target=target, line=number, kind="import"))
    return sorted(edges, key=lambda e: (e.target, e.line or 0))


def build_graph(
    root: Path,
    files: list[str],
    *,
    exclude: tuple[str, ...] = (),
    max_files: int = DEFAULT_BUDGET.max_graph_files,
    max_edges: int = DEFAULT_BUDGET.max_graph_edges,
) -> ImportGraph:
    """Build the import graph for repository ``files`` (code files only) within budgets."""

    reader = _Reader(root)
    all_nodes = sorted(
        {
            path
            for path in files
            if is_code_path(path) and not is_excluded(path, exclude)
        }
    )
    truncated = False
    if len(all_nodes) > max_files:
        nodes = all_nodes[:max_files]
        truncated = True
    else:
        nodes = all_nodes
    files_set = set(nodes)
    index = _module_index(nodes)
    edges: list[Edge] = []
    unparsed: list[str] = []
    for path in nodes:
        ext = suffix(path)
        if ext in {".py", ".pyi"}:
            text = reader.read(path)
            if text is not None:
                edges.extend(_python_edges(path, text, index, files_set, unparsed))
        elif ext in _JS_EXTENSIONS:
            text = reader.read(path)
            if text is not None:
                edges.extend(_js_edges(path, text, files_set))
        if len(edges) > max_edges:
            truncated = True
            edges = edges[:max_edges]
            break
    unique_edges = sorted(
        set(edges), key=lambda e: (e.source, e.target, e.line or 0, e.kind)
    )
    return ImportGraph(
        nodes=nodes,
        edges=unique_edges,
        unparsed=sorted(set(unparsed)),
        truncated=truncated,
    )


def related_tests(changed: list[str], files: list[str]) -> list[str]:
    """Find test paths that by naming convention correspond to changed sources."""

    result: set[str] = set()
    all_files = set(files)
    for path in changed:
        if is_test_path(path):
            continue
        ext = suffix(path)
        pure = PurePosixPath(path)
        stem = pure.stem.lower()
        if not stem:
            continue
        directory = posixpath.dirname(path)
        for candidate in files:
            if not is_test_path(candidate):
                continue
            cpath = PurePosixPath(candidate)
            cstem = cpath.stem.lower()
            cext = suffix(candidate)
            if ext in {".py"} and cext in {".py", ".pyi"}:
                if cstem in {f"test_{stem}", f"{stem}_test"}:
                    result.add(candidate)
            elif ext in _JS_EXTENSIONS and cext in _JS_EXTENSIONS:
                if cstem in {
                    stem,
                    f"{stem}.test",
                    f"{stem}.spec",
                    f"{stem}_test",
                    f"{stem}.tests",
                }:
                    result.add(candidate)
            elif ext == ".go" and cext == ".go":
                expected = posixpath.join(directory, f"{stem}_test.go")
                if candidate.lower() == expected.lower() and candidate in all_files:
                    result.add(candidate)
            elif ext == cext and cext not in {".py", ".go"} and cext not in _JS_EXTENSIONS:
                if cstem in {f"{stem}test", f"{stem}tests", f"test{stem}", f"{stem}_test", f"{stem}_spec"}:
                    result.add(candidate)
    return sorted(result)


def _related_docs(
    reader: _Reader,
    changed: list[str],
    files: list[str],
    exclude: tuple[str, ...],
) -> list[dict[str, object]]:
    terms_by_path: dict[str, list[str]] = {}
    for path in changed:
        pure = PurePosixPath(path)
        terms = [path, pure.name]
        stem = pure.stem
        if len(stem) >= 4 and stem.lower() not in _DOC_SKIP_STEMS and stem not in terms:
            terms.append(stem)
        terms_by_path[path] = terms
    if not terms_by_path:
        return []
    doc_files = [
        path
        for path in files
        if is_doc_path(path)
        and not is_historical_doc(path)
        and not is_excluded(path, exclude)
        and path not in terms_by_path
    ]
    results: list[dict[str, object]] = []
    for doc in sorted(doc_files):
        text = reader.read(doc)
        if not text:
            continue
        matched: list[str] = []
        matched_paths: list[str] = []
        for changed_path, terms in terms_by_path.items():
            for term in terms:
                pattern = re.compile(rf"(?<![\w.-]){re.escape(term)}(?![\w-])")
                if pattern.search(text):
                    matched.append(term)
                    if changed_path not in matched_paths:
                        matched_paths.append(changed_path)
                    break
        if matched_paths:
            results.append(
                {"path": doc, "changed": sorted(matched_paths), "matched": sorted(set(matched))}
            )
    return results


def analyze_impact(
    root: Path,
    changed: list[str],
    files: list[str],
    *,
    exclude: tuple[str, ...] = (),
    max_depth: int | None = None,
) -> dict[str, object]:
    """Compute dependents, related tests and related docs for ``changed`` paths."""

    graph = build_graph(root, files, exclude=exclude)
    changed_sorted = sorted(set(changed))
    changed_set = set(changed_sorted)
    distances = graph.distances_from(changed_set, max_depth=max_depth)
    direct = sorted(path for path, distance in distances.items() if distance == 1)
    transitive = [
        {"path": path, "distance": distance}
        for path, distance in sorted(distances.items())
        if distance >= 2
    ]
    reader = _Reader(root)
    tests = related_tests(changed_sorted, graph.nodes)
    docs = _related_docs(reader, changed_sorted, files, exclude)
    graph_summary: dict[str, object] = {"nodes": len(graph.nodes), "edges": len(graph.edges)}
    if graph.truncated:
        graph_summary["truncated"] = True
    return {
        "tool": "ctxproof",
        "version": __version__,
        "schema": IMPACT_SCHEMA_VERSION,
        "changed": changed_sorted,
        "direct_dependents": direct,
        "transitive_dependents": transitive,
        "related_tests": tests,
        "related_docs": docs,
        "graph": graph_summary,
    }


def render_impact_text(impact: dict[str, object]) -> str:
    """Render a compact human-readable impact summary."""

    lines = [
        "ctxproof impact analysis",
        "",
        f"Graph: {impact['graph']['nodes']} nodes, {impact['graph']['edges']} edges",  # type: ignore[index]
        "",
    ]

    def section(title: str, items: list[str]) -> None:
        lines.append(f"{title} ({len(items)})")
        if items:
            for item in items:
                lines.append(f"  - {item}")
        else:
            lines.append("  (none)")
        lines.append("")

    section("Changed", [str(p) for p in impact["changed"]])  # type: ignore[union-attr]
    section("Direct dependents", [str(p) for p in impact["direct_dependents"]])  # type: ignore[union-attr]
    transitive = [
        f"{entry['path']} (distance {entry['distance']})"
        for entry in impact["transitive_dependents"]  # type: ignore[union-attr]
    ]
    section("Transitive dependents", transitive)
    section("Related tests", [str(p) for p in impact["related_tests"]])  # type: ignore[union-attr]
    docs = [
        f"{entry['path']} (mentions {', '.join(entry['changed'])})"  # type: ignore[index]
        for entry in impact["related_docs"]  # type: ignore[union-attr]
    ]
    section("Related docs", docs)
    return "\n".join(lines).rstrip() + "\n"
