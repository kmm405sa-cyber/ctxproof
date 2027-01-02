"""Deterministic offline token optimization engine for agent and review context.

Supports offline zero-dependency estimators (``chars-per-4`` and structural
``code-aware``), plus optional exact ``tiktoken`` BPE encodings
(``o200k_base``, ``cl100k_base``, ``p50k_base``) when installed and cached locally.
Exact UTF-8 byte and character savings are always recorded alongside token counts
so reductions remain verifiable regardless of model tokenizer differences.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import inspect
import json
import math
import os
import re
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from . import __version__, astpy, lang_parsers
from .agent import load_contract, verify_contract
from .budgets import DEFAULT_BUDGET
from .cache import VerificationCache, default_cache_dir
from .config import Config, config_digest
from .depgraph import analyze_impact
from .execsec import redact_secrets, secret_values_from_env
from .gitio import GitError, list_repo_files
from .model import ChangeSet, FileChange, Line, Report
from .paths import is_excluded, posix, repo_path, safe_read_bytes, suffix
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction
from .scanner import scan
from .textsafe import clean_inline

if TYPE_CHECKING:
    pass

TOKEN_OPT_SCHEMA_VERSION = 1
MIN_BUDGET_TOKENS = 64
DEFAULT_TOKENIZER = "chars-per-4"
EXACT_TOKENIZERS: tuple[str, ...] = ("o200k_base", "cl100k_base", "p50k_base")
HEURISTIC_TOKENIZERS: tuple[str, ...] = ("chars-per-4", "code-aware")
TOKENIZER_CHOICES: tuple[str, ...] = (
    "auto",
    *HEURISTIC_TOKENIZERS,
    *EXACT_TOKENIZERS,
)

_TOKEN_CHUNK_RE = re.compile(
    r"\r?\n[ \t]*"
    r"|[ \t]+"
    r"|[A-Za-z0-9_]+"
    r"|[^\x00-\x7f]+"
    r"|[^\sA-Za-z0-9_\x00-\x7f]+",
)
_IDENT_PART_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|_|$)|[0-9]+|_+")

VALID_KINDS: frozenset[str] = frozenset(
    {"finding", "diff", "symbol", "impact", "doc", "contract"}
)
_KIND_ORDER: dict[str, int] = {
    "finding": 1,
    "diff": 2,
    "symbol": 3,
    "impact": 4,
    "doc": 5,
    "contract": 6,
}
_FINDING_PRIORITY: dict[str, int] = {
    "error": 100,
    "warning": 95,
    "info": 90,
}
_DIFF_PRIORITY = 80
_AFFECTED_SYMBOL_PRIORITY = 62
_FILE_SYMBOL_PRIORITY = 60
_UNCHANGED_SYMBOL_PRIORITY = 58
_IMPACT_DEP_PRIORITY = 42
_IMPACT_TEST_PRIORITY = 40
_DOC_PRIORITY = 30
_CONTRACT_PRIORITY = 20

_MAX_HUNK_GAP_LINES = 3
_MAX_FALLBACK_SYMBOL_BODY_LINES = 80
_MAX_FALLBACK_FILE_SYMBOLS = 20
_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache"}
)
_UNSAFE_CONTROL_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs"})
_LINE_SEP_CATEGORIES: frozenset[str] = frozenset({"Zl", "Zp"})


def _chars_per_4_tokens(text: str) -> int:
    if not text:
        return 0
    return math.ceil(len(text) / 4)


def _code_aware_tokens(text: str) -> int:
    """Zero-dependency subword/code-aware heuristic calibrated across code, JSON, docs, and UTF-8."""

    if not text:
        return 0
    total = 0.0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        tok = match.group(0)
        if tok[0] in "\r\n":
            indent = len(tok) - (2 if tok.startswith("\r\n") else 1)
            total += 1.0 + (indent / 4.0)
        elif tok[0] in (" ", "\t"):
            total += max(0.25, len(tok) / 4.0)
        elif tok[0].isascii() and (tok[0].isalnum() or tok[0] == "_"):
            parts = _IDENT_PART_RE.findall(tok)
            if not parts:
                total += max(1.0, len(tok) / 4.5)
            else:
                for part in parts:
                    if set(part) == {"_"}:
                        total += 0.7
                    elif part.isdigit():
                        total += math.ceil(len(part) / 3)
                    else:
                        total += max(1.0, math.ceil(len(part) / 5))
        elif not tok[0].isascii():
            utf8_len = len(tok.encode("utf-8"))
            total += max(1.0, utf8_len * 0.42)
        else:
            total += max(1.0, len(tok) * 0.95)
    return max(1, math.ceil(total))


def _has_local_tiktoken_cache() -> bool:
    for env_key in ("TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR"):
        raw = os.environ.get(env_key, "").strip()
        if raw and Path(raw).is_dir():
            return any(Path(raw).iterdir())
    temp_cache = Path(tempfile.gettempdir()) / "data-gym-cache"
    return temp_cache.is_dir() and any(temp_cache.iterdir())


def _load_tiktoken_encoder(encoding_name: str) -> Callable[[str], int]:
    if "tiktoken" in sys.modules and sys.modules["tiktoken"] is not None:
        mod = sys.modules["tiktoken"]
    elif importlib.util.find_spec("tiktoken") is not None:
        mod = importlib.import_module("tiktoken")
    else:
        raise ValueError(
            f"exact tokenizer {encoding_name!r} requires optional 'tiktoken' package "
            "(install with: pip install 'ctxproof[tokens]')"
        )
    try:
        enc = mod.get_encoding(encoding_name)
    except Exception as exc:
        raise ValueError(
            f"failed to load tiktoken encoding {encoding_name!r}: {clean_inline(exc)}"
        ) from exc

    def _count(text: str) -> int:
        if not text:
            return 0
        try:
            return int(len(enc.encode(text, disallowed_special=())))
        except TypeError:
            return int(len(enc.encode(text)))

    return _count


def available_tokenizers() -> dict[str, object]:
    """Report supported token counting modes and local optional BPE availability."""

    tiktoken_mod = sys.modules.get("tiktoken")
    tiktoken_installed = tiktoken_mod is not None or importlib.util.find_spec("tiktoken") is not None
    return {
        "default": DEFAULT_TOKENIZER,
        "choices": list(TOKENIZER_CHOICES),
        "heuristic": list(HEURISTIC_TOKENIZERS),
        "exact_bpe": list(EXACT_TOKENIZERS),
        "tiktoken_available": bool(tiktoken_installed),
        "tiktoken_cache_present": bool(_has_local_tiktoken_cache()) if tiktoken_installed else False,
    }


def resolve_tokenizer(tokenizer: str = DEFAULT_TOKENIZER) -> tuple[str, bool, Callable[[str], int]]:
    """Resolve ``tokenizer`` into ``(resolved_name, exact_tokenizer, counter_fn)``."""

    if not isinstance(tokenizer, str) or tokenizer not in TOKENIZER_CHOICES:
        allowed = ", ".join(TOKENIZER_CHOICES)
        raise ValueError(f"unsupported tokenizer {tokenizer!r} (choose from: {allowed})")

    if tokenizer == "chars-per-4":
        return "chars-per-4", False, _chars_per_4_tokens
    if tokenizer == "code-aware":
        return "code-aware", False, _code_aware_tokens
    if tokenizer in EXACT_TOKENIZERS:
        return tokenizer, True, _load_tiktoken_encoder(tokenizer)

    # "auto": use locally cached o200k_base only if available offline; never fetch remotely.
    has_mock_or_cache = (
        ("tiktoken" in sys.modules and sys.modules["tiktoken"] is not None)
        or (importlib.util.find_spec("tiktoken") is not None and _has_local_tiktoken_cache())
    )
    if has_mock_or_cache:
        try:
            counter = _load_tiktoken_encoder("o200k_base")
            return "o200k_base", True, counter
        except ValueError:
            pass
    return "code-aware", False, _code_aware_tokens


def count_tokens(text: str, *, tokenizer: str = DEFAULT_TOKENIZER) -> int:
    """Count or estimate tokens for ``text`` under ``tokenizer``."""

    _, _, counter = resolve_tokenizer(tokenizer)
    return counter(text)


def estimate_tokens(text: str, *, tokenizer: str = DEFAULT_TOKENIZER) -> int:
    """Estimate or count tokens for ``text`` (defaults to offline ``chars-per-4``).

    ``chars-per-4`` and ``code-aware`` are deterministic offline approximations,
    not exact consumption measurements across all vendor BPE/SentencePiece models.
    Pass ``cl100k_base`` or ``o200k_base`` when optional ``tiktoken`` is installed.
    """

    return count_tokens(text, tokenizer=tokenizer)


@dataclass(frozen=True)
class PackedItem:
    """A single context unit selected to fit within the token budget."""

    kind: str  # "finding" | "diff" | "symbol" | "impact" | "doc" | "contract"
    path: str | None
    title: str
    content: str
    priority: int
    tokens: int

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "path": self.path,
            "title": self.title,
            "content": self.content,
            "priority": self.priority,
            "tokens": self.tokens,
        }


@dataclass(frozen=True)
class OmittedItem:
    """A candidate context unit omitted because of budget or filtering limits."""

    kind: str
    path: str | None
    title: str
    tokens: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "path": self.path,
            "title": self.title,
            "tokens": self.tokens,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class OptimizedContext:
    """Budget-bounded, secret-redacted context bundle with savings metrics."""

    schema: int
    budget_tokens: int
    baseline_tokens: int
    optimized_tokens: int
    saved_tokens: int
    reduction_percent: float
    truncated: bool
    items: tuple[PackedItem, ...]
    omitted: tuple[OmittedItem, ...]
    metadata: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "ctxproof",
            "version": __version__,
            "schema": self.schema,
            "budget_tokens": self.budget_tokens,
            "baseline_tokens": self.baseline_tokens,
            "optimized_tokens": self.optimized_tokens,
            "saved_tokens": self.saved_tokens,
            "reduction_percent": self.reduction_percent,
            "truncated": self.truncated,
            "items": [item.to_dict() for item in self.items],
            "omitted": [item.to_dict() for item in self.omitted],
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class _SymbolInfo:
    name: str
    kind: str
    line: int
    end_line: int | None
    signature: str
    parent: str | None = None
    body: str | None = None


def _sanitize_multiline(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Redact secrets and strip unsafe control/bidi characters while keeping newlines."""

    redacted = redact_secrets(text, extra_secrets=extra_secrets)
    out: list[str] = []
    for ch in redacted:
        if ch in {"\n", "\t"}:
            out.append(ch)
            continue
        if ch == "\r":
            continue
        cat = unicodedata.category(ch)
        if cat in _LINE_SEP_CATEGORIES:
            out.append("\n")
            continue
        if cat in _UNSAFE_CONTROL_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _sanitize_inline(
    text: object,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Redact secrets first, then normalize into a safe single-line string."""

    if text is None:
        return ""
    redacted = redact_secrets(str(text), extra_secrets=extra_secrets)
    return clean_inline(redacted)


class _RepoReader:
    """Cached, containment-checked repository reader using ``safe_read_bytes``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, str | None] = {}

    def read_text(self, rel: str) -> str | None:
        norm = posix(rel)
        if norm in self._cache:
            return self._cache[norm]
        data = safe_read_bytes(self.root, norm, max_bytes=DEFAULT_BUDGET.max_file_bytes)
        text: str | None = None
        if data is not None and b"\0" not in data[:8000]:
            text = data.decode("utf-8", errors="replace")
        self._cache[norm] = text
        return text


def _collect_repo_files(root: Path, changes: ChangeSet, excludes: tuple[str, ...]) -> list[str]:
    try:
        files = list_repo_files(root)
    except GitError:
        files = []
        root_real = Path(os.path.realpath(root))
        if root_real.is_dir():
            for dirpath, dirnames, filenames in os.walk(root_real):
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_WALK_DIRS)
                for fname in sorted(filenames):
                    full = Path(dirpath) / fname
                    rel = full.relative_to(root_real).as_posix()
                    if repo_path(root, rel) is not None:
                        files.append(rel)
    existing = set(files)
    for change in changes.files:
        if not change.is_deleted:
            rel = posix(change.path)
            if repo_path(root, rel) is not None and (root / rel).is_file():
                existing.add(rel)
    return sorted(p for p in existing if not is_excluded(p, excludes))


def _scan_for_report(root: Path, changes: ChangeSet, config: Config, *, use_cache: bool) -> tuple[Report, str | None]:
    try:
        if changes.mode == "staged":
            return scan(root, config, staged=True, use_cache=use_cache), None
        if changes.mode == "range" and changes.label.startswith("commit range "):
            spec = changes.label[len("commit range ") :]
            return scan(root, config, range_spec=spec, use_cache=use_cache), None
        return scan(root, config, use_cache=use_cache), None
    except GitError as exc:
        fallback = Report(
            repository=root.name or "repository",
            mode=changes.mode,
            label=changes.label,
            changes=changes,
            findings=[],
            fail_on=config.fail_on or "error",
            profile=config.profile,
        )
        return fallback, clean_inline(exc)


def _make_item(
    *,
    kind: str,
    path: str | None,
    title: str,
    content: str,
    priority: int,
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> PackedItem:
    return PackedItem(
        kind=kind,
        path=path,
        title=title,
        content=content,
        priority=priority,
        tokens=counter(content),
    )


def _finding_items(
    report: Report,
    *,
    extra_secrets: Sequence[str],
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> list[PackedItem]:
    items: list[PackedItem] = []
    for finding in sorted(report.findings, key=lambda item: item.sort_key()):
        rel = posix(finding.file) if finding.file else None
        loc = clean_inline(rel) if rel else "repository"
        if rel and finding.line:
            loc = f"{loc}:{finding.line}"
        msg = _sanitize_inline(finding.message, extra_secrets=extra_secrets)
        fix = _sanitize_inline(finding.fix, extra_secrets=extra_secrets)
        content = f"[{finding.severity.upper()}] {finding.rule} {loc}: {msg}\nfix: {fix}"
        items.append(
            _make_item(
                kind="finding",
                path=rel,
                title=f"{finding.rule}: {_sanitize_inline(finding.title, extra_secrets=extra_secrets)}",
                content=content,
                priority=_FINDING_PRIORITY.get(finding.severity, 90),
                counter=counter,
            )
        )
    return items


def _contiguous_runs(lines: list[Line]) -> list[list[Line]]:
    if not lines:
        return []
    ordered = sorted(lines, key=lambda ln: ln.number)
    runs: list[list[Line]] = [[ordered[0]]]
    for ln in ordered[1:]:
        if ln.number - runs[-1][-1].number <= _MAX_HUNK_GAP_LINES:
            runs[-1].append(ln)
        else:
            runs.append([ln])
    return runs


def _pair_diff_hunks(change: FileChange) -> list[tuple[list[Line], list[Line]]]:
    """Pair removed and added line runs into hunks using cumulative line-offset tracking."""

    rem_runs = _contiguous_runs(change.removed)
    add_runs = _contiguous_runs(change.added)
    hunks: list[tuple[list[Line], list[Line]]] = []
    ri = 0
    ai = 0
    line_delta = 0

    while ri < len(rem_runs) and ai < len(add_runs):
        r_run = rem_runs[ri]
        a_run = add_runs[ai]
        shifted_r = r_run[0].number + line_delta
        if abs(a_run[0].number - shifted_r) <= _MAX_HUNK_GAP_LINES:
            hunks.append((r_run, a_run))
            line_delta += len(a_run) - len(r_run)
            ri += 1
            ai += 1
        elif shifted_r < a_run[0].number:
            hunks.append((r_run, []))
            line_delta -= len(r_run)
            ri += 1
        else:
            hunks.append(([], a_run))
            line_delta += len(a_run)
            ai += 1

    while ri < len(rem_runs):
        hunks.append((rem_runs[ri], []))
        ri += 1
    while ai < len(add_runs):
        hunks.append(([], add_runs[ai]))
        ai += 1

    return hunks


def _diff_items(
    changes: ChangeSet,
    *,
    extra_secrets: Sequence[str],
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> list[PackedItem]:
    items: list[PackedItem] = []
    for change in sorted(changes.files, key=lambda item: posix(item.path)):
        rel = posix(change.path)
        safe_rel = clean_inline(rel)
        if change.binary:
            items.append(
                _make_item(
                    kind="diff",
                    path=rel,
                    title=f"diff {safe_rel}",
                    content=f"binary {change.status}: {safe_rel}",
                    priority=_DIFF_PRIORITY,
                    counter=counter,
                )
            )
            continue
        if not change.added and not change.removed:
            if change.old_path:
                body = f"{change.status}: {clean_inline(posix(change.old_path))} -> {safe_rel}"
            else:
                body = f"{change.status}: {safe_rel} (0 line changes)"
            items.append(
                _make_item(
                    kind="diff",
                    path=rel,
                    title=f"diff {safe_rel}",
                    content=body,
                    priority=_DIFF_PRIORITY,
                    counter=counter,
                )
            )
            continue

        for rem_run, add_run in _pair_diff_hunks(change):
            if rem_run and add_run:
                header = (
                    f"@@ -{rem_run[0].number},{len(rem_run)} "
                    f"+{add_run[0].number},{len(add_run)} @@"
                )
            elif rem_run:
                header = f"@@ -{rem_run[0].number},{len(rem_run)} +0,0 @@"
            else:
                header = f"@@ -0,0 +{add_run[0].number},{len(add_run)} @@"
            raw_lines = [f"- {ln.text}" for ln in rem_run] + [f"+ {ln.text}" for ln in add_run]
            body = _sanitize_multiline("\n".join(raw_lines), extra_secrets=extra_secrets)
            content = f"{safe_rel} {header}\n{body}"
            items.append(
                _make_item(
                    kind="diff",
                    path=rel,
                    title=f"diff {safe_rel} {header}",
                    content=content,
                    priority=_DIFF_PRIORITY,
                    counter=counter,
                )
            )
    return items


def _resolve_symbol_map(
    root: Path,
    repo_files: list[str],
    changed_paths: list[str],
    config: Config,
    symbol_map: Any,
    *,
    use_cache: bool,
) -> tuple[Any, str]:
    if symbol_map is not None:
        return symbol_map, "symbol_map"
    try:
        from .symbol_map import build_symbol_map
    except ImportError:
        return None, "ast/syntax"
    try:
        sig = inspect.signature(build_symbol_map)
        params = sig.parameters
        if "include_paths" in params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        ):
            cache_obj: VerificationCache | None = None
            if use_cache and "cache" in params:
                cache_obj = VerificationCache(
                    default_cache_dir(root),
                    enabled=True,
                    config_digest=config_digest(config),
                )
            kwargs: dict[str, Any] = {}
            if "config" in params:
                kwargs["config"] = config
            if "cache" in params:
                kwargs["cache"] = cache_obj
            if "include_paths" in params:
                kwargs["include_paths"] = set(changed_paths) if changed_paths else set()
            built = build_symbol_map(root, **kwargs)
        else:
            built = build_symbol_map(root, repo_files)  # type: ignore[misc]
    except (GitError, TypeError):
        return None, "ast/syntax"
    if built is None:
        return None, "ast/syntax"
    return built, "symbol_map"


def _format_symbol_sig(display_name: str, kind: str, raw_sig: object) -> str:
    sig_text = str(raw_sig or "").strip()
    if not sig_text:
        return f"{kind} {display_name}" if kind else display_name
    if sig_text.startswith("("):
        return f"{display_name}{sig_text}"
    return sig_text


def _coerce_symbol_entry(raw: Any, default_path: str | None = None) -> _SymbolInfo | None:
    if isinstance(raw, Mapping):
        entry_path = raw.get("path") or raw.get("file")
        if default_path is not None and entry_path and posix(str(entry_path)) != default_path:
            return None
        name = raw.get("qualified_name") or raw.get("name")
        if not name:
            return None
        kind = str(raw.get("kind", "symbol"))
        line_val = raw.get("line", raw.get("start_line", 0))
        end_val = raw.get("end_line")
        return _SymbolInfo(
            name=str(name),
            kind=kind,
            line=int(line_val or 0),
            end_line=int(end_val) if isinstance(end_val, int) else None,
            signature=_format_symbol_sig(str(name), kind, raw.get("signature")),
            parent=str(raw["parent"]) if raw.get("parent") else None,
            body=str(raw["body"]) if raw.get("body") is not None else None,
        )
    name = getattr(raw, "qualified_name", None) or getattr(raw, "name", None)
    if not name:
        return None
    entry_path = getattr(raw, "path", None) or getattr(raw, "file", None)
    if default_path is not None and entry_path and posix(str(entry_path)) != default_path:
        return None
    kind = str(getattr(raw, "kind", "symbol"))
    line_val = getattr(raw, "line", None)
    if line_val is None:
        line_val = getattr(raw, "start_line", 0)
    end_val = getattr(raw, "end_line", None)
    return _SymbolInfo(
        name=str(name),
        kind=kind,
        line=int(line_val or 0),
        end_line=int(end_val) if isinstance(end_val, int) else None,
        signature=_format_symbol_sig(str(name), kind, getattr(raw, "signature", None)),
        parent=str(getattr(raw, "parent", None)) if getattr(raw, "parent", None) else None,
        body=str(getattr(raw, "body", None)) if getattr(raw, "body", None) is not None else None,
    )


def _extract_from_symbol_map(symbol_map: Any, rel: str) -> list[_SymbolInfo]:
    if symbol_map is None:
        return []
    raw_entries: Any = None
    for attr in ("for_file", "symbols_for"):
        fn = getattr(symbol_map, attr, None)
        if callable(fn):
            raw_entries = fn(rel)
            break
    if raw_entries is None and isinstance(symbol_map, Mapping):
        if rel in symbol_map:
            raw_entries = symbol_map[rel]
        elif isinstance(symbol_map.get("files"), Mapping) and rel in symbol_map["files"]:
            raw_entries = symbol_map["files"][rel]
        elif isinstance(symbol_map.get("symbols"), Sequence):
            raw_entries = symbol_map["symbols"]
    if raw_entries is None:
        files_attr = getattr(symbol_map, "files", None)
        symbols_attr = getattr(symbol_map, "symbols", None)
        if isinstance(files_attr, Mapping) and rel in files_attr:
            raw_entries = files_attr[rel]
        elif isinstance(symbols_attr, Mapping) and rel in symbols_attr:
            raw_entries = symbols_attr[rel]
        elif isinstance(symbols_attr, Sequence):
            raw_entries = symbols_attr
    if raw_entries is None:
        return []
    if isinstance(raw_entries, Mapping) and "symbols" in raw_entries:
        raw_entries = raw_entries["symbols"]
    if not isinstance(raw_entries, Sequence) or isinstance(raw_entries, (str, bytes)):
        return []
    out: list[_SymbolInfo] = []
    for entry in raw_entries:
        coerced = _coerce_symbol_entry(entry, default_path=rel)
        if coerced is not None:
            out.append(coerced)
    return out


def _safe_unparse(node: ast.AST, fallback: str = "...") -> str:
    try:
        return ast.unparse(node)
    except (AttributeError, TypeError, ValueError, RecursionError):
        return fallback


def _format_py_fn_sig(qualname: str, node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
    args_str = _safe_unparse(node.args)
    ret_str = f" -> {_safe_unparse(node.returns)}" if node.returns is not None else ""
    return f"{prefix}{qualname}({args_str}){ret_str}"


def _extract_python_symbols(text: str) -> list[_SymbolInfo]:
    parsed = astpy.parse_source(text)
    if parsed.tree is None:
        return []
    out: list[_SymbolInfo] = []
    for node in parsed.tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append(
                _SymbolInfo(
                    name=node.name,
                    kind="async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
                    line=node.lineno,
                    end_line=getattr(node, "end_lineno", None),
                    signature=_format_py_fn_sig(node.name, node),
                )
            )
        elif isinstance(node, ast.ClassDef):
            methods = [
                child
                for child in node.body
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            bases = ""
            if node.bases:
                bases = "(" + ", ".join(_safe_unparse(b, "...") for b in node.bases) + ")"
            if not methods:
                out.append(
                    _SymbolInfo(
                        name=node.name,
                        kind="class",
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", None),
                        signature=f"class {node.name}{bases}",
                    )
                )
            else:
                out.append(
                    _SymbolInfo(
                        name=node.name,
                        kind="class",
                        line=node.lineno,
                        end_line=methods[0].lineno - 1 if methods[0].lineno > node.lineno else node.lineno,
                        signature=f"class {node.name}{bases}",
                    )
                )
                for method in methods:
                    qual = f"{node.name}.{method.name}"
                    out.append(
                        _SymbolInfo(
                            name=qual,
                            kind="method",
                            line=method.lineno,
                            end_line=getattr(method, "end_lineno", None),
                            signature=_format_py_fn_sig(qual, method),
                            parent=node.name,
                        )
                    )
    return out


def _extract_syntax_symbols(rel: str, text: str) -> list[_SymbolInfo]:
    if suffix(rel) in {".py", ".pyi"}:
        return _extract_python_symbols(text)
    if lang_parsers.detect_language(rel) != "unknown":
        syn = lang_parsers.analyze_syntax(rel, text)
        out: list[_SymbolInfo] = []
        for sym in syn.symbols:
            qual = f"{sym.parent}.{sym.name}" if sym.parent and sym.kind in {"method", "function"} else sym.name
            sig = f"{qual}{sym.signature}" if sym.signature else qual
            out.append(
                _SymbolInfo(
                    name=qual,
                    kind=sym.kind,
                    line=sym.line,
                    end_line=None,
                    signature=sig,
                    parent=sym.parent,
                )
            )
        return out
    if supports_symbol_extraction(rel):
        line_map: dict[str, int] = {}
        names = defined_symbols_in_text(rel, text)
        if names:
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                for name in names:
                    if name not in line_map and re.search(rf"\b{re.escape(name)}\b", raw_line):
                        line_map[name] = idx
        return [
            _SymbolInfo(
                name=name,
                kind="symbol",
                line=line_map.get(name, 1),
                end_line=None,
                signature=name,
            )
            for name in names
        ]
    return []


def _symbol_span_end(lines: list[str], sym: _SymbolInfo, next_start: int | None) -> int:
    if sym.end_line is not None and sym.end_line >= sym.line:
        return min(len(lines), sym.end_line)
    start = max(1, sym.line)
    if next_start is not None and next_start > start:
        return min(len(lines), next_start - 1)
    return len(lines)


def _infer_end_line(lines: list[str], sym: _SymbolInfo, next_start: int | None) -> int:
    if sym.end_line is not None and sym.end_line >= sym.line:
        return min(len(lines), sym.end_line)
    start = max(1, sym.line)
    span_end = _symbol_span_end(lines, sym, next_start)
    return min(span_end, start + _MAX_FALLBACK_SYMBOL_BODY_LINES - 1)


def _symbol_items(
    changes: ChangeSet,
    reader: _RepoReader,
    resolved_map: Any,
    *,
    include_bodies: bool,
    extra_secrets: Sequence[str],
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> tuple[list[PackedItem], bool]:
    items: list[PackedItem] = []
    used_any_symbol = False

    for change in sorted(changes.files, key=lambda item: posix(item.path)):
        if change.is_deleted or change.binary:
            continue
        rel = posix(change.path)
        text = reader.read_text(rel)
        if text is None:
            continue
        lines = text.splitlines()
        symbols = _extract_from_symbol_map(resolved_map, rel)
        if not symbols:
            symbols = _extract_syntax_symbols(rel, text)
        if not symbols:
            continue
        used_any_symbol = True

        ordered = sorted(symbols, key=lambda s: (s.line, s.name))
        changed_lines = {ln.number for ln in change.added}
        if not changed_lines:
            changed_lines = {ln.number for ln in change.removed}
        changed_text = "\n".join(
            [ln.text for ln in change.added] + [ln.text for ln in change.removed]
        )

        affected_indices: set[int] = set()
        for idx, sym in enumerate(ordered):
            next_line = ordered[idx + 1].line if idx + 1 < len(ordered) else None
            end_line = _symbol_span_end(lines, sym, next_line)
            if change.is_new:
                affected_indices.add(idx)
                continue
            if sym.line >= 1 and any(sym.line <= ln <= end_line for ln in changed_lines):
                affected_indices.add(idx)
                continue
            leaf = sym.name.rsplit(".", 1)[-1]
            if leaf and re.search(rf"\b{re.escape(leaf)}\b", changed_text):
                affected_indices.add(idx)

        emit_indices: list[tuple[int, int]] = []
        if affected_indices:
            for idx in sorted(affected_indices):
                emit_indices.append((idx, _AFFECTED_SYMBOL_PRIORITY))
            if include_bodies:
                for idx in range(len(ordered)):
                    if idx not in affected_indices:
                        emit_indices.append((idx, _UNCHANGED_SYMBOL_PRIORITY))
        else:
            prio = _FILE_SYMBOL_PRIORITY if not include_bodies else _UNCHANGED_SYMBOL_PRIORITY
            for idx in range(min(len(ordered), _MAX_FALLBACK_FILE_SYMBOLS)):
                emit_indices.append((idx, prio))

        safe_rel = clean_inline(rel)
        for idx, priority in emit_indices:
            sym = ordered[idx]
            next_line = ordered[idx + 1].line if idx + 1 < len(ordered) else None
            end_line = _infer_end_line(lines, sym, next_line)
            safe_sig = _sanitize_inline(sym.signature, extra_secrets=extra_secrets)
            line_tag = f"L{sym.line}" if sym.line >= 1 else "L?"
            if include_bodies:
                if sym.body is not None:
                    raw_body = sym.body
                elif sym.line >= 1 and lines:
                    raw_body = "\n".join(lines[sym.line - 1 : end_line])
                else:
                    raw_body = sym.signature
                body = _sanitize_multiline(raw_body, extra_secrets=extra_secrets)
                content = f"{safe_rel} {line_tag} ({sym.kind}) {safe_sig}\n{body}"
            else:
                content = f"{safe_rel} {line_tag} ({sym.kind}): {safe_sig}"
            items.append(
                _make_item(
                    kind="symbol",
                    path=rel,
                    title=f"symbol {_sanitize_inline(sym.name, extra_secrets=extra_secrets)} ({safe_rel})",
                    content=content,
                    priority=priority,
                    counter=counter,
                )
            )

    return items, used_any_symbol


def _impact_and_doc_items(
    impact: dict[str, object],
    reader: _RepoReader,
    *,
    extra_secrets: Sequence[str],
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> list[PackedItem]:
    items: list[PackedItem] = []

    direct = [str(p) for p in impact.get("direct_dependents", [])]  # type: ignore[union-attr]
    transitive = [
        entry
        for entry in impact.get("transitive_dependents", [])  # type: ignore[union-attr]
        if isinstance(entry, dict) and entry.get("path")
    ]
    if direct or transitive:
        dep_lines: list[str] = []
        if direct:
            dep_lines.append("direct dependents:")
            dep_lines.extend(f"- {clean_inline(p)}" for p in direct)
        if transitive:
            dep_lines.append("transitive dependents:")
            dep_lines.extend(
                f"- {clean_inline(entry['path'])} (distance {int(entry.get('distance', 0))})"
                for entry in transitive
            )
        items.append(
            _make_item(
                kind="impact",
                path=None,
                title="reverse dependents",
                content="\n".join(dep_lines),
                priority=_IMPACT_DEP_PRIORITY,
                counter=counter,
            )
        )

    tests = [str(p) for p in impact.get("related_tests", [])]  # type: ignore[union-attr]
    if tests:
        test_lines = ["related test targets:", *(f"- {clean_inline(t)}" for t in tests)]
        items.append(
            _make_item(
                kind="impact",
                path=None,
                title="related tests",
                content="\n".join(test_lines),
                priority=_IMPACT_TEST_PRIORITY,
                counter=counter,
            )
        )

    docs = [
        entry
        for entry in impact.get("related_docs", [])  # type: ignore[union-attr]
        if isinstance(entry, dict) and entry.get("path")
    ]
    for entry in docs:
        doc_path = posix(str(entry["path"]))
        changed_refs = ", ".join(clean_inline(c) for c in entry.get("changed", []))
        matched_terms = [str(m) for m in entry.get("matched", [])]
        matched_display = ", ".join(clean_inline(m) for m in matched_terms)
        lines = [
            f"doc: {clean_inline(doc_path)}",
            f"references: {changed_refs} (matched: {matched_display})",
        ]
        doc_text = reader.read_text(doc_path)
        if doc_text:
            for doc_line in doc_text.splitlines():
                if any(term and term in doc_line for term in matched_terms):
                    excerpt = _sanitize_inline(doc_line, extra_secrets=extra_secrets)[:160]
                    if excerpt:
                        lines.append(f"excerpt: {excerpt}")
                    break
        items.append(
            _make_item(
                kind="doc",
                path=doc_path,
                title=f"doc {clean_inline(doc_path)}",
                content="\n".join(lines),
                priority=_DOC_PRIORITY,
                counter=counter,
            )
        )

    return items


def _contract_items(
    root: Path,
    contract_path: str,
    resolved_contract: Path,
    report: Report,
    *,
    extra_secrets: Sequence[str],
    counter: Callable[[str], int] = _chars_per_4_tokens,
) -> list[PackedItem]:
    contract = load_contract(resolved_contract)
    verification = verify_contract(root, contract, report, run_checks=False)
    counts = verification.counts
    header = (
        f"contract {clean_inline(contract.id)}: verdict={verification.verdict} "
        f"state={verification.effective_state} "
        f"({counts['verified']} verified, {counts['refuted']} refuted, {counts['unverified']} unverified)"
    )
    lines = [header]
    for claim in verification.claims:
        reason = _sanitize_inline(claim.reason, extra_secrets=extra_secrets)
        lines.append(f"- {clean_inline(claim.id)} [{claim.status}] ({claim.kind}): {reason}")
    rel_contract = posix(contract_path)
    return [
        _make_item(
            kind="contract",
            path=rel_contract,
            title=f"contract {clean_inline(contract.id)}",
            content="\n".join(lines),
            priority=_CONTRACT_PRIORITY,
            counter=counter,
        )
    ]


def optimize_context(
    root: Path,
    changes: ChangeSet,
    *,
    config: Config | None = None,
    budget_tokens: int = 4000,
    report: Report | None = None,
    symbol_map: Any = None,
    contract_path: str | None = None,
    include_bodies: bool = False,
    use_cache: bool = True,
    tokenizer: str = DEFAULT_TOKENIZER,
) -> OptimizedContext:
    """Pack high-signal verification context within ``budget_tokens``.

    Records exact model-agnostic UTF-8 byte & character counts alongside token counts
    under ``tokenizer`` (``chars-per-4``, ``code-aware``, ``auto``, or optional exact
    ``tiktoken`` BPE encodings ``o200k_base`` / ``cl100k_base`` / ``p50k_base``).
    """

    root_path = Path(root)
    if (
        isinstance(budget_tokens, bool)
        or not isinstance(budget_tokens, int)
        or budget_tokens < MIN_BUDGET_TOKENS
    ):
        raise ValueError(f"budget_tokens must be an integer >= {MIN_BUDGET_TOKENS}")

    resolved_tokenizer, exact_tokenizer, counter = resolve_tokenizer(tokenizer)

    resolved_contract: Path | None = None
    if contract_path is not None:
        if not isinstance(contract_path, str) or not contract_path.strip():
            raise ValueError("contract_path must be a non-empty repository-relative path")
        resolved_contract = repo_path(root_path, contract_path)
        if resolved_contract is None:
            raise ValueError(f"invalid or escaping contract_path: {contract_path!r}")

    resolved_config = config if config is not None else Config()
    env_secrets = secret_values_from_env()
    reader = _RepoReader(root_path)

    scan_fallback: str | None = None
    if report is not None:
        active_report = report
    else:
        active_report, scan_fallback = _scan_for_report(
            root_path, changes, resolved_config, use_cache=use_cache
        )

    repo_files = _collect_repo_files(root_path, changes, resolved_config.exclude)
    changed_paths = sorted({posix(p) for p in changes.paths()})
    impact = analyze_impact(
        root_path,
        changed_paths,
        repo_files,
        exclude=resolved_config.exclude,
    )

    related_tests = {posix(str(p)) for p in impact.get("related_tests", [])}  # type: ignore[union-attr]
    related_docs = {
        posix(str(entry["path"]))
        for entry in impact.get("related_docs", [])  # type: ignore[union-attr]
        if isinstance(entry, dict) and entry.get("path")
    }
    baseline_paths = sorted(set(changed_paths) | related_tests | related_docs)
    baseline_tokens = 0
    baseline_bytes = 0
    baseline_chars = 0
    baseline_code_aware = 0
    for rel in baseline_paths:
        text = reader.read_text(rel)
        if text is not None:
            baseline_tokens += counter(text)
            baseline_bytes += len(text.encode("utf-8"))
            baseline_chars += len(text)
            baseline_code_aware += _code_aware_tokens(text)

    resolved_map, symbol_source = _resolve_symbol_map(
        root_path,
        repo_files,
        changed_paths,
        resolved_config,
        symbol_map,
        use_cache=use_cache,
    )

    candidates: list[PackedItem] = []
    candidates.extend(_finding_items(active_report, extra_secrets=env_secrets, counter=counter))
    candidates.extend(_diff_items(changes, extra_secrets=env_secrets, counter=counter))
    sym_items, used_symbols = _symbol_items(
        changes,
        reader,
        resolved_map,
        include_bodies=include_bodies,
        extra_secrets=env_secrets,
        counter=counter,
    )
    if not used_symbols and symbol_map is None and symbol_source != "symbol_map":
        symbol_source = "none"
    candidates.extend(sym_items)
    candidates.extend(
        _impact_and_doc_items(impact, reader, extra_secrets=env_secrets, counter=counter)
    )
    if contract_path is not None and resolved_contract is not None:
        candidates.extend(
            _contract_items(
                root_path,
                contract_path,
                resolved_contract,
                active_report,
                extra_secrets=env_secrets,
                counter=counter,
            )
        )

    candidates.sort(
        key=lambda item: (-item.priority, _KIND_ORDER.get(item.kind, 99))
    )

    packed: list[PackedItem] = []
    omitted: list[OmittedItem] = []
    used_tokens = 0

    for item in candidates:
        if used_tokens + item.tokens <= budget_tokens:
            packed.append(item)
            used_tokens += item.tokens
        else:
            omitted.append(
                OmittedItem(
                    kind=item.kind,
                    path=item.path,
                    title=item.title,
                    tokens=item.tokens,
                    reason="budget_exceeded",
                )
            )

    optimized_tokens = sum(item.tokens for item in packed)
    saved_tokens = max(0, baseline_tokens - optimized_tokens)
    reduction_percent = (
        round((saved_tokens / baseline_tokens) * 100.0, 2) if baseline_tokens > 0 else 0.0
    )

    optimized_bytes = sum(len(item.content.encode("utf-8")) for item in packed)
    optimized_chars = sum(len(item.content) for item in packed)
    saved_bytes = max(0, baseline_bytes - optimized_bytes)
    saved_chars = max(0, baseline_chars - optimized_chars)
    byte_reduction_percent = (
        round((saved_bytes / baseline_bytes) * 100.0, 2) if baseline_bytes > 0 else 0.0
    )
    optimized_code_aware = sum(_code_aware_tokens(item.content) for item in packed)

    if exact_tokenizer:
        estimator_note = (
            f"Exact {resolved_tokenizer} BPE token count via optional tiktoken; "
            "other model families (Claude, Gemini, Llama, non-target GPT encodings) still differ."
        )
    elif resolved_tokenizer == "chars-per-4":
        estimator_note = (
            "Deterministic offline chars-per-4 heuristic estimate (math.ceil(len(text)/4)); "
            "not vendor BPE exact across GPT/Claude/Gemini/Llama (especially on dense syntax or non-ASCII text)."
        )
    else:
        estimator_note = (
            "Deterministic offline code-aware subword/UTF-8 heuristic estimate; "
            "closer to source-code BPE segmentation than chars-per-4, yet still not exact across all models."
        )

    packed_min = 0 if optimized_tokens == 0 else min(optimized_tokens, math.floor(optimized_tokens * 0.85))
    packed_max = 0 if optimized_tokens == 0 else max(optimized_tokens, math.ceil(optimized_tokens * 1.35))

    metadata: dict[str, object] = {
        "estimator": resolved_tokenizer,
        "requested_tokenizer": tokenizer,
        "exact_tokenizer": exact_tokenizer,
        "exact_bytes_verified": True,
        "baseline_bytes": baseline_bytes,
        "optimized_bytes": optimized_bytes,
        "saved_bytes": saved_bytes,
        "byte_reduction_percent": byte_reduction_percent,
        "baseline_chars": baseline_chars,
        "optimized_chars": optimized_chars,
        "saved_chars": saved_chars,
        "baseline_code_aware_tokens": baseline_code_aware,
        "optimized_code_aware_tokens": optimized_code_aware,
        "estimated_packed_token_range": {
            "min": packed_min,
            "max": packed_max,
            "note": (
                "Heuristic cross-model uncertainty band; use byte_reduction_percent for exact "
                "model-agnostic payload reduction or pass --tokenizer o200k_base/cl100k_base."
            ),
        },
        "estimator_note": estimator_note,
        "include_bodies": include_bodies,
        "use_cache": use_cache,
        "mode": changes.mode,
        "label": clean_inline(changes.label),
        "touched_files": len(changed_paths),
        "baseline_files": len(baseline_paths),
        "direct_dependents": len(impact.get("direct_dependents", [])),  # type: ignore[arg-type]
        "transitive_dependents": len(impact.get("transitive_dependents", [])),  # type: ignore[arg-type]
        "related_tests": len(related_tests),
        "related_docs": len(related_docs),
        "symbol_source": symbol_source,
        "contract_path": posix(contract_path) if contract_path is not None else None,
        "priority_order": ["finding", "diff", "symbol", "impact", "doc", "contract"],
    }
    if scan_fallback is not None:
        metadata["scan_fallback"] = scan_fallback

    return OptimizedContext(
        schema=TOKEN_OPT_SCHEMA_VERSION,
        budget_tokens=budget_tokens,
        baseline_tokens=baseline_tokens,
        optimized_tokens=optimized_tokens,
        saved_tokens=saved_tokens,
        reduction_percent=reduction_percent,
        truncated=bool(omitted),
        items=tuple(packed),
        omitted=tuple(omitted),
        metadata=metadata,
    )


def _md_fence(content: str) -> str:
    longest = 0
    current = 0
    for ch in content:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return "`" * max(3, longest + 1)


def _render_text(opt: OptimizedContext) -> str:
    estimator = clean_inline(opt.metadata.get("estimator", "chars-per-4"))
    exact_flag = bool(opt.metadata.get("exact_tokenizer", False))
    mode_label = "exact BPE" if exact_flag else "heuristic; varies across models"
    bytes_line = ""
    if "baseline_bytes" in opt.metadata and "optimized_bytes" in opt.metadata:
        b_base = int(opt.metadata["baseline_bytes"])  # type: ignore[arg-type]
        b_opt = int(opt.metadata["optimized_bytes"])  # type: ignore[arg-type]
        b_saved = int(opt.metadata.get("saved_bytes", max(0, b_base - b_opt)))  # type: ignore[arg-type]
        b_pct = float(opt.metadata.get("byte_reduction_percent", 0.0))  # type: ignore[arg-type]
        bytes_line = f"  Bytes      {b_opt}/{b_base} UTF-8 B (saved {b_saved} B, {b_pct:.2f}% exact)"
    lines = [
        f"ctxproof v{__version__} \u00b7 optimized context",
        "",
        f"  Budget     {opt.optimized_tokens}/{opt.budget_tokens} tokens ({estimator}, {mode_label})",
        f"  Baseline   {opt.baseline_tokens} tokens",
        f"  Saved      {opt.saved_tokens} tokens ({opt.reduction_percent:.2f}%)",
        *([bytes_line] if bytes_line else []),
        f"  Truncated  {'yes' if opt.truncated else 'no'} "
        f"({len(opt.items)} packed, {len(opt.omitted)} omitted)",
        "",
    ]
    if not opt.items:
        lines.append("  (no packed items)")
        lines.append("")
    else:
        for item in opt.items:
            path_part = f" {clean_inline(item.path)}" if item.path else ""
            lines.append(
                f"  [{item.kind.upper()} p={item.priority} {item.tokens} tok]{path_part} "
                f"{clean_inline(item.title)}"
            )
            for body_line in _sanitize_multiline(item.content).splitlines():
                lines.append(f"    {body_line}")
            lines.append("")

    if opt.omitted:
        lines.append("  Omitted items:")
        for om in opt.omitted:
            path_part = f" ({clean_inline(om.path)})" if om.path else ""
            lines.append(
                f"    - [{om.kind}] {clean_inline(om.title)}{path_part} "
                f"[{om.tokens} tok] reason={clean_inline(om.reason)}"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_markdown(opt: OptimizedContext) -> str:
    from .render import _md_table_code, _md_text

    estimator = clean_inline(opt.metadata.get("estimator", "chars-per-4"))
    exact_flag = bool(opt.metadata.get("exact_tokenizer", False))
    mode_note = (
        f"exact `{estimator}` BPE; other model families still vary"
        if exact_flag
        else f"deterministic `{estimator}` heuristic; not exact across GPT/Claude/Gemini/Llama"
    )
    byte_rows: list[str] = []
    if "baseline_bytes" in opt.metadata and "optimized_bytes" in opt.metadata:
        b_base = int(opt.metadata["baseline_bytes"])  # type: ignore[arg-type]
        b_opt = int(opt.metadata["optimized_bytes"])  # type: ignore[arg-type]
        b_saved = int(opt.metadata.get("saved_bytes", max(0, b_base - b_opt)))  # type: ignore[arg-type]
        b_pct = float(opt.metadata.get("byte_reduction_percent", 0.0))  # type: ignore[arg-type]
        byte_rows = [
            f"| Baseline UTF-8 bytes (exact) | {b_base} |",
            f"| Optimized UTF-8 bytes (exact) | {b_opt} |",
            f"| Saved UTF-8 bytes (exact) | {b_saved} ({b_pct:.2f}%) |",
        ]
    lines = [
        "# ctxproof optimized context",
        "",
        f"**Budget:** `{opt.optimized_tokens}/{opt.budget_tokens}` tokens "
        f"({mode_note}) "
        f"\u00b7 **Saved:** `{opt.saved_tokens}` tokens (`{opt.reduction_percent:.2f}%`) "
        f"\u00b7 **Truncated:** `{'yes' if opt.truncated else 'no'}`",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Baseline tokens ({estimator}) | {opt.baseline_tokens} |",
        f"| Optimized tokens ({estimator}) | {opt.optimized_tokens} |",
        f"| Saved tokens ({estimator}) | {opt.saved_tokens} ({opt.reduction_percent:.2f}%) |",
        *byte_rows,
        f"| Packed items | {len(opt.items)} |",
        f"| Omitted items | {len(opt.omitted)} |",
        "",
        "## Packed context",
        "",
    ]
    if not opt.items:
        lines.extend(["No packed items.", ""])
    else:
        for item in opt.items:
            path_note = f" ({_md_table_code(item.path)})" if item.path else ""
            lines.append(
                f"### [{_md_text(item.kind)}] {_md_text(item.title)}{path_note} "
                f"(`{item.tokens}` tok)"
            )
            lines.append("")
            safe_body = _sanitize_multiline(item.content)
            fence = _md_fence(safe_body)
            lines.append(fence)
            lines.append(safe_body)
            lines.append(fence)
            lines.append("")

    if opt.omitted:
        lines.extend(
            [
                "## Omitted items",
                "",
                "| Kind | Path | Title | Tokens | Reason |",
                "|---|---|---|---|---|",
            ]
        )
        for om in opt.omitted:
            path_cell = _md_table_code(om.path) if om.path else "-"
            lines.append(
                f"| {_md_table_code(om.kind)} | {path_cell} | {_md_text(om.title)} "
                f"| {om.tokens} | {_md_table_code(om.reason)} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_optimized_context(opt: OptimizedContext, fmt: str = "text") -> str:
    """Render ``opt`` in ``text``, ``markdown``, or ``json`` format."""

    if fmt == "text":
        return _render_text(opt)
    if fmt == "markdown":
        return _render_markdown(opt)
    if fmt == "json":
        return json.dumps(opt.to_dict(), indent=2, ensure_ascii=False) + "\n"
    raise ValueError(f"unknown optimized context format: {fmt}")
