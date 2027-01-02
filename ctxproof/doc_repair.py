"""Deterministic, read-only-by-default automatic documentation repair."""

from __future__ import annotations

import difflib
import json
import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from . import mdlinks
from .config import Config, load_config
from .context import Context
from .gitio import GitError, list_repo_files
from .model import ChangeSet
from .paths import (
    has_unsafe_path_shape,
    is_code_path,
    is_doc_path,
    is_excluded,
    is_historical_doc,
    is_reparse_or_symlink,
    is_test_path,
    posix,
    repo_path,
    safe_read_bytes,
    suffix,
)
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction
from .textsafe import clean_inline

_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_FENCE_CLOSE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*$")
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
_INLINE_LINK_RE = re.compile(
    r"!?\[(?:[^\[\]\\]|\\.|\[[^\]]*\])*\]\(\s*(<[^>\n]+>|[^)\s]+)"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)"
)
_REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)")
_FLAG_RE = re.compile(r"(?<![\w-])--([a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?![\w-])")
_SKIP_SYMBOLS = frozenset(
    {"main", "init", "call", "test", "setup", "teardown", "setUp", "tearDown"}
)

_EDIT_KIND_ORDER: dict[str, int] = {
    "broken_link": 0,
    "renamed_symbol": 1,
    "removed_link_flag": 2,
}


class DocRepairError(ValueError):
    """Raised when a documentation repair target fails safety or format checks."""


@dataclass(frozen=True)
class DocRepairEdit:
    """One deterministic documentation edit proposed or applied to a file."""

    file: str
    line: int
    kind: str  # "broken_link" | "renamed_symbol" | "removed_link_flag"
    old_text: str
    new_text: str
    reason: str
    confidence: str  # "high" | "medium"

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "old_text": self.old_text,
            "new_text": self.new_text,
            "reason": self.reason,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class DocManualItem:
    """One documentation issue requiring manual author review."""

    file: str
    line: int | None
    kind: str
    target: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "target": self.target,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DocRepairResult:
    """Summary of planned or applied documentation repairs and remaining broken links."""

    applied: bool
    edits: tuple[DocRepairEdit, ...]
    manual_review: tuple[DocManualItem, ...]
    files_modified: tuple[str, ...]
    patch: str
    post_check_broken_links: int

    def to_dict(self) -> dict[str, object]:
        return {
            "applied": self.applied,
            "edits": [edit.to_dict() for edit in self.edits],
            "manual_review": [item.to_dict() for item in self.manual_review],
            "files_modified": list(self.files_modified),
            "patch": self.patch,
            "post_check_broken_links": self.post_check_broken_links,
        }


@dataclass(frozen=True)
class _LinkSpan:
    raw: str
    span_start: int
    span_end: int
    target_start: int
    target_end: int


def _is_valid_symbol(name: str) -> bool:
    return len(name) >= 4 and not name.startswith("__") and name not in _SKIP_SYMBOLS


def _name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w$]){re.escape(name)}(?![\w$])")


def _flag_pattern(flag: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-]){re.escape(flag)}(?![\w-])")


def _has_symlink_component(root: Path, norm_rel: str) -> bool:
    probe = Path(os.path.realpath(root))
    for part in PurePosixPath(norm_rel).parts:
        probe = probe / part
        if is_reparse_or_symlink(probe):
            return True
    return False


def _validate_doc_target(root: Path, rel: str) -> tuple[str, Path]:
    """Validate that ``rel`` resolves to an existing non-symlink doc file inside ``root``."""

    if not isinstance(rel, str) or not rel or "\0" in rel:
        raise DocRepairError(f"invalid documentation target path: {rel!r}")
    norm = posix(rel)
    if has_unsafe_path_shape(norm):
        raise DocRepairError(f"unsafe documentation target path: {rel}")
    if not is_doc_path(norm):
        raise DocRepairError(f"target is not a documentation file: {rel}")
    target = repo_path(root, norm)
    if target is None:
        raise DocRepairError(f"documentation target escapes repository: {rel}")
    if _has_symlink_component(root, norm):
        raise DocRepairError(f"documentation target is or traverses a symlink: {rel}")
    if not target.exists():
        raise DocRepairError(f"documentation target does not exist: {rel}")
    if is_reparse_or_symlink(target):
        raise DocRepairError(f"documentation target is a symlink: {rel}")
    if not target.is_file():
        raise DocRepairError(f"documentation target is not a regular file: {rel}")
    return norm, target


def _split_raw_target(raw: str) -> tuple[str, bool]:
    """Return ``(query_and_anchor_suffix, had_angle_brackets)`` for a raw link target."""

    inner = raw.strip()
    had_angles = inner.startswith("<") and inner.endswith(">")
    if had_angles:
        inner = inner[1:-1].strip()
    q_idx = inner.find("?")
    h_idx = inner.find("#")
    indices = [idx for idx in (q_idx, h_idx) if idx != -1]
    suffix_part = inner[min(indices) :] if indices else ""
    return suffix_part, had_angles


def _format_relative_target(
    doc_file: str,
    dest_path: str,
    *,
    suffix_part: str,
    had_angles: bool,
) -> str:
    """Compute a Markdown-safe relative link target from ``doc_file`` to ``dest_path``."""

    dirname = posixpath.dirname(doc_file) or "."
    rel_path = posixpath.relpath(dest_path, dirname)
    if had_angles:
        return f"<{rel_path}{suffix_part}>"
    if any(ch.isspace() for ch in rel_path):
        rel_path = quote(rel_path, safe="/~._-")
    return f"{rel_path}{suffix_part}"


def _find_link_spans(line: str) -> list[_LinkSpan]:
    """Locate inline and reference-definition links outside inline code spans on one line."""

    cleaned = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
    spans: list[_LinkSpan] = []
    for match in _INLINE_LINK_RE.finditer(cleaned):
        spans.append(
            _LinkSpan(
                raw=match.group(1),
                span_start=match.start(),
                span_end=match.end(),
                target_start=match.start(1),
                target_end=match.end(1),
            )
        )
    ref = _REF_DEF_RE.match(cleaned)
    if ref:
        spans.append(
            _LinkSpan(
                raw=ref.group(1),
                span_start=ref.start(),
                span_end=ref.end(),
                target_start=ref.start(1),
                target_end=ref.end(1),
            )
        )
    return spans


def _iter_non_fenced_lines(text: str):
    """Yield ``(line_number, line_text, in_fence)`` using the mdlinks fence rules."""

    fence_char: str | None = None
    fence_len = 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for number, raw_line in enumerate(lines, start=1):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if fence_char is not None:
            close = _FENCE_CLOSE_RE.match(line)
            if close and close.group(1)[0] == fence_char and len(close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            yield number, line, True
            continue
        opening = _FENCE_OPEN_RE.match(line)
        if opening:
            fence_char = opening.group(1)[0]
            fence_len = len(opening.group(1))
            yield number, line, True
            continue
        yield number, line, False


def _repo_defined_symbols(ctx: Context) -> set[str]:
    defined: set[str] = set()
    for path in ctx.code_files():
        if is_test_path(path) or not supports_symbol_extraction(path):
            continue
        text = ctx.read_text(path)
        if text is not None:
            defined.update(defined_symbols_in_text(path, text))
    return defined


def _collect_symbol_changes(
    ctx: Context,
    changes: ChangeSet,
) -> tuple[dict[str, str], set[str]]:
    """Return ``(symbol_renames, non_rename_removed_symbols)`` from ``changes``."""

    repo_defined = _repo_defined_symbols(ctx)
    renames: dict[str, str] = {}
    ambiguous_renames: set[str] = set()
    manual_removed: set[str] = set()

    for change in changes.files:
        if not is_code_path(change.path) or is_test_path(change.path):
            continue
        if not supports_symbol_extraction(change.path):
            continue

        raw_removed = defined_symbols_in_text(
            change.path, "\n".join(line.text for line in change.removed)
        )
        raw_removed_set = set(raw_removed)
        truly_removed = list(
            dict.fromkeys(
                name
                for name in raw_removed
                if _is_valid_symbol(name) and name not in repo_defined
            )
        )
        if not truly_removed:
            continue

        if change.is_deleted or change.status == "added":
            manual_removed.update(truly_removed)
            continue

        raw_added = defined_symbols_in_text(
            change.path, "\n".join(line.text for line in change.added)
        )
        truly_added = list(
            dict.fromkeys(
                name
                for name in raw_added
                if _is_valid_symbol(name) and name not in raw_removed_set
            )
        )
        if len(truly_removed) == 1 and len(truly_added) == 1:
            old_name = truly_removed[0]
            new_name = truly_added[0]
            if old_name in renames and renames[old_name] != new_name:
                ambiguous_renames.add(old_name)
                manual_removed.add(old_name)
            elif old_name not in ambiguous_renames:
                renames[old_name] = new_name
        else:
            manual_removed.update(truly_removed)

    for old_name in ambiguous_renames:
        renames.pop(old_name, None)
    manual_removed.difference_update(renames.keys())
    return renames, manual_removed


def _collect_removed_flags(ctx: Context, changes: ChangeSet) -> set[str]:
    """Return CLI flags removed in code changes and absent from remaining code files."""

    candidates: set[str] = set()
    for change in changes.files:
        if not is_code_path(change.path):
            continue
        for line in change.removed:
            for match in _FLAG_RE.finditer(line.text):
                candidates.add(match.group(0))
    if not candidates:
        return set()

    pending = set(candidates)
    patterns = {flag: _flag_pattern(flag) for flag in candidates}
    for path in ctx.code_files():
        if not pending:
            break
        text = ctx.read_text(path)
        if text is None:
            continue
        for flag in list(pending):
            if flag in text and patterns[flag].search(text):
                pending.discard(flag)
    return pending


def _split_lines_preserve_eol(raw_text: str) -> tuple[list[str], list[str], bool]:
    """Split ``raw_text`` on ``\\n`` while recording per-line ``\\r`` markers and trailing newline."""

    has_trailing_nl = raw_text.endswith("\n")
    raw_chunks = raw_text.split("\n")
    if has_trailing_nl:
        raw_chunks.pop()
    bodies: list[str] = []
    crs: list[str] = []
    for chunk in raw_chunks:
        if chunk.endswith("\r"):
            bodies.append(chunk[:-1])
            crs.append("\r")
        else:
            bodies.append(chunk)
            crs.append("")
    return bodies, crs, has_trailing_nl


def _join_lines_preserve_eol(bodies: list[str], crs: list[str], has_trailing_nl: bool) -> str:
    rebuilt = [f"{body}{cr}" for body, cr in zip(bodies, crs)]
    if has_trailing_nl:
        rebuilt.append("")
    return "\n".join(rebuilt)


def _replace_edit_on_line(line: str, edit: DocRepairEdit) -> str | None:
    """Apply a single edit on ``line`` respecting inline code boundaries."""

    if not edit.old_text or edit.old_text == edit.new_text:
        return None
    code_spans = [(m.start(), m.end()) for m in _INLINE_CODE_RE.finditer(line)]
    start = 0
    while True:
        idx = line.find(edit.old_text, start)
        if idx == -1:
            return None
        if edit.kind == "broken_link":
            if any(span_start <= idx < span_end for span_start, span_end in code_spans):
                start = idx + 1
                continue
        elif edit.kind == "renamed_symbol":
            end_idx = idx + len(edit.old_text)
            if (idx > 0 and line[idx - 1] == "`") or (
                end_idx < len(line) and line[end_idx] == "`"
            ):
                start = idx + 1
                continue
            if any(span_start < idx < span_end for span_start, span_end in code_spans):
                start = idx + 1
                continue
        return line[:idx] + edit.new_text + line[idx + len(edit.old_text) :]


def _apply_edits_to_text(
    raw_text: str,
    edits: list[DocRepairEdit],
    file_rel: str,
) -> tuple[str, str, list[DocManualItem]]:
    """Apply ``edits`` to ``raw_text`` in memory and return ``(new_raw_text, patch, unapplied)``."""

    orig_bodies, crs, has_trailing_nl = _split_lines_preserve_eol(raw_text)
    new_bodies = list(orig_bodies)
    unapplied: list[DocManualItem] = []

    ordered = sorted(
        edits,
        key=lambda e: (
            e.line,
            _EDIT_KIND_ORDER.get(e.kind, 99),
            e.old_text,
            e.new_text,
        ),
    )
    for edit in ordered:
        idx = edit.line - 1
        if idx < 0 or idx >= len(new_bodies):
            unapplied.append(
                DocManualItem(
                    file=file_rel,
                    line=edit.line,
                    kind=edit.kind,
                    target=edit.old_text,
                    reason=f"cannot apply edit: line {edit.line} is out of range",
                )
            )
            continue
        updated = _replace_edit_on_line(new_bodies[idx], edit)
        if updated is None:
            unapplied.append(
                DocManualItem(
                    file=file_rel,
                    line=edit.line,
                    kind=edit.kind,
                    target=edit.old_text,
                    reason=f"cannot apply edit: '{clean_inline(edit.old_text)}' not found on line {edit.line}",
                )
            )
            continue
        new_bodies[idx] = updated

    if new_bodies == orig_bodies:
        return raw_text, "", unapplied

    new_raw_text = _join_lines_preserve_eol(new_bodies, crs, has_trailing_nl)
    diff_lines = list(
        difflib.unified_diff(
            orig_bodies,
            new_bodies,
            fromfile=f"a/{file_rel}",
            tofile=f"b/{file_rel}",
            lineterm="",
        )
    )
    patch = ("\n".join(diff_lines) + "\n") if diff_lines else ""
    return new_raw_text, patch, unapplied


def _count_broken_links_in_docs(
    doc_texts: dict[str, str],
    existing_files: frozenset[str],
    existing_dirs: frozenset[str],
) -> int:
    """Count remaining broken relative Markdown links across ``doc_texts``."""

    broken = 0
    for doc, text in sorted(doc_texts.items()):
        if suffix(doc) == ".rst":
            continue
        seen: set[tuple[int, str]] = set()
        for number, raw in mdlinks.iter_links(text):
            target = mdlinks.clean_target(raw)
            if target is None:
                continue
            resolved = mdlinks.resolve_relative(doc, target)
            if resolved is None:
                key = (number, f"escape:{target}")
                if key not in seen:
                    seen.add(key)
                    broken += 1
                continue
            exists = (resolved in existing_files) or (resolved.rstrip("/") in existing_dirs)
            if not exists:
                key = (number, target)
                if key not in seen:
                    seen.add(key)
                    broken += 1
    return broken


def _repo_snapshot_for_post_check(root: Path, config: Config) -> tuple[list[str], frozenset[str], frozenset[str]]:
    """Collect doc paths, existing files, and existing dirs safely (git or plain tree)."""

    try:
        repo_files = list_repo_files(root)
    except GitError:
        repo_files = []
        root_real = Path(os.path.realpath(root))
        for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d != ".git" and not is_reparse_or_symlink(Path(dirpath) / d)
            )
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if is_reparse_or_symlink(full):
                    continue
                try:
                    rel = full.relative_to(root_real).as_posix()
                except ValueError:
                    continue
                if repo_path(root, rel) is not None:
                    repo_files.append(rel)

    file_set = frozenset(repo_files)
    dirs: set[str] = {""}
    for rel in repo_files:
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))
    docs = [
        path
        for path in sorted(repo_files)
        if is_doc_path(path)
        and not is_historical_doc(path)
        and not is_excluded(path, config.exclude)
    ]
    return docs, file_set, frozenset(dirs)


def _read_utf8_doc(root: Path, norm_rel: str) -> str:
    data = safe_read_bytes(root, norm_rel)
    if data is None:
        raise DocRepairError(f"cannot read documentation file: {norm_rel}")
    if b"\0" in data[:8000]:
        raise DocRepairError(f"documentation file appears to be binary: {norm_rel}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocRepairError(f"documentation file is not valid UTF-8: {norm_rel}") from exc


def plan_doc_repairs(
    root: Path,
    changes: ChangeSet,
    *,
    config: Config | None = None,
) -> DocRepairResult:
    """Plan deterministic documentation repairs without modifying any files on disk."""

    resolved_config = config or Config()
    ctx = Context(root=root, changes=changes, config=resolved_config)

    renamed_map: dict[str, str] = {}
    for change in changes.files:
        if change.status == "renamed" and change.old_path and not change.is_deleted:
            renamed_map[posix(change.old_path)] = posix(change.path)

    candidate_files = [
        path
        for path in ctx.repo_files()
        if not is_historical_doc(path) and not is_excluded(path, resolved_config.exclude)
    ]
    by_basename: dict[str, list[str]] = {}
    by_casefold_path: dict[str, list[str]] = {}
    for path in sorted(set(candidate_files)):
        base = posixpath.basename(path)
        by_basename.setdefault(base, []).append(path)
        by_casefold_path.setdefault(path.casefold(), []).append(path)

    symbol_renames, manual_removed_symbols = _collect_symbol_changes(ctx, changes)
    removed_flags = _collect_removed_flags(ctx, changes)

    symbol_patterns = {
        sym: _name_pattern(sym) for sym in set(symbol_renames) | manual_removed_symbols
    }
    backtick_patterns = {
        old_name: re.compile(rf"(?<!`)`{re.escape(old_name)}`(?!`)")
        for old_name in symbol_renames
    }
    flag_patterns = {flag: _flag_pattern(flag) for flag in removed_flags}

    edits: list[DocRepairEdit] = []
    manual_items: list[DocManualItem] = []

    for doc in sorted(ctx.doc_files()):
        if _has_symlink_component(root, doc):
            manual_items.append(
                DocManualItem(
                    file=doc,
                    line=None,
                    kind="symlink",
                    target=doc,
                    reason="skipped symlinked documentation file; automatic repair does not edit symlinks",
                )
            )
            continue

        text = ctx.read_text(doc)
        if text is None:
            continue

        is_rst = suffix(doc) == ".rst"
        links_by_line: dict[int, list[str]] = {}
        if not is_rst:
            for number, raw in mdlinks.iter_links(text):
                links_by_line.setdefault(number, []).append(raw)

        reported_manual_symbols: set[str] = set()
        reported_manual_flags: set[str] = set()

        for number, line, in_fence in _iter_non_fenced_lines(text):
            # 1. Broken relative Markdown links outside code fences/inline code.
            if not is_rst and not in_fence and number in links_by_line:
                spans = _find_link_spans(line)
                raw_list = links_by_line[number]
                if len(spans) == len(raw_list):
                    for span in spans:
                        target = mdlinks.clean_target(span.raw)
                        if target is None:
                            continue
                        resolved = mdlinks.resolve_relative(doc, target)
                        if resolved is None:
                            manual_items.append(
                                DocManualItem(
                                    file=doc,
                                    line=number,
                                    kind="broken_link",
                                    target=target,
                                    reason=f"broken relative link '{target}' escapes repository",
                                )
                            )
                            continue
                        if ctx.path_exists(resolved):
                            continue

                        suffix_part, had_angles = _split_raw_target(span.raw)
                        dest_path: str | None = None
                        confidence = "high"
                        reason = ""

                        if resolved in renamed_map:
                            candidate = renamed_map[resolved]
                            if ctx.path_exists(candidate) and not is_excluded(
                                candidate, resolved_config.exclude
                            ):
                                dest_path = candidate
                                confidence = "high"
                                reason = f"target '{resolved}' was renamed to '{candidate}'"
                        elif not target.endswith("/"):
                            broken_base = posixpath.basename(resolved)
                            exact_matches = [
                                m for m in by_basename.get(broken_base, []) if m != doc
                            ]
                            if len(exact_matches) == 1:
                                dest_path = exact_matches[0]
                                confidence = "medium"
                                reason = (
                                    f"broken target '{target}' matches unique repository file "
                                    f"'{dest_path}'"
                                )
                            elif len(exact_matches) > 1:
                                sample = ", ".join(exact_matches[:5])
                                manual_items.append(
                                    DocManualItem(
                                        file=doc,
                                        line=number,
                                        kind="broken_link",
                                        target=target,
                                        reason=(
                                            f"ambiguous target '{target}': multiple files match "
                                            f"basename '{broken_base}' ({sample})"
                                        ),
                                    )
                                )
                                continue
                            else:
                                case_matches = [
                                    m
                                    for m in by_casefold_path.get(resolved.casefold(), [])
                                    if m != doc
                                ]
                                if len(case_matches) == 1:
                                    dest_path = case_matches[0]
                                    confidence = "high"
                                    reason = (
                                        f"target '{resolved}' matches repository path casing "
                                        f"'{dest_path}'"
                                    )

                        if dest_path is None:
                            manual_items.append(
                                DocManualItem(
                                    file=doc,
                                    line=number,
                                    kind="broken_link",
                                    target=target,
                                    reason=(
                                        f"broken relative link '{target}' has no deterministic "
                                        "replacement in repository"
                                    ),
                                )
                            )
                            continue

                        new_raw = _format_relative_target(
                            doc,
                            dest_path,
                            suffix_part=suffix_part,
                            had_angles=had_angles,
                        )
                        old_expr = line[span.span_start : span.span_end]
                        rel_start = span.target_start - span.span_start
                        rel_end = span.target_end - span.span_start
                        new_expr = old_expr[:rel_start] + new_raw + old_expr[rel_end:]
                        if old_expr != new_expr:
                            edits.append(
                                DocRepairEdit(
                                    file=doc,
                                    line=number,
                                    kind="broken_link",
                                    old_text=old_expr,
                                    new_text=new_expr,
                                    reason=reason,
                                    confidence=confidence,
                                )
                            )

            # 2. Renamed symbols: 1-to-1 rename updates backticked `OldName`.
            for old_name, new_name in sorted(symbol_renames.items()):
                if old_name not in line:
                    continue
                if not is_rst and not in_fence:
                    code_spans = [(m.start(), m.end()) for m in _INLINE_CODE_RE.finditer(line)]
                    for match in backtick_patterns[old_name].finditer(line):
                        idx = match.start()
                        if any(s < idx < e for s, e in code_spans):
                            continue
                        edits.append(
                            DocRepairEdit(
                                file=doc,
                                line=number,
                                kind="renamed_symbol",
                                old_text=f"`{old_name}`",
                                new_text=f"`{new_name}`",
                                reason=f"symbol '{old_name}' was renamed to '{new_name}'",
                                confidence="medium",
                            )
                        )
                    remaining_line = backtick_patterns[old_name].sub(f"`{new_name}`", line)
                else:
                    remaining_line = line

                if (
                    old_name not in reported_manual_symbols
                    and old_name in remaining_line
                    and symbol_patterns[old_name].search(remaining_line)
                ):
                    reported_manual_symbols.add(old_name)
                    manual_items.append(
                        DocManualItem(
                            file=doc,
                            line=number,
                            kind="renamed_symbol",
                            target=old_name,
                            reason=(
                                f"documentation mentions renamed symbol '{old_name}' outside "
                                f"backticked `{old_name}` (consider updating to '{new_name}')"
                            ),
                        )
                    )

            # 3. Non-rename removed symbols -> manual review.
            for sym in sorted(manual_removed_symbols):
                if sym in reported_manual_symbols:
                    continue
                if sym in line and symbol_patterns[sym].search(line):
                    reported_manual_symbols.add(sym)
                    manual_items.append(
                        DocManualItem(
                            file=doc,
                            line=number,
                            kind="removed_symbol",
                            target=sym,
                            reason=f"documentation mentions removed symbol '{sym}'",
                        )
                    )

            # 4. Removed CLI flags -> manual review.
            for flag in sorted(removed_flags):
                if flag in reported_manual_flags:
                    continue
                if flag in line and flag_patterns[flag].search(line):
                    reported_manual_flags.add(flag)
                    manual_items.append(
                        DocManualItem(
                            file=doc,
                            line=number,
                            kind="removed_flag",
                            target=flag,
                            reason=f"documentation still advertises removed CLI flag '{flag}'",
                        )
                    )

    edits.sort(
        key=lambda e: (
            e.file,
            e.line,
            _EDIT_KIND_ORDER.get(e.kind, 99),
            e.old_text,
            e.new_text,
        )
    )
    manual_items.sort(
        key=lambda m: (m.file, m.line or 0, m.kind, m.target, m.reason)
    )

    # Simulate edits strictly in memory to produce unified diff & post-check broken link count.
    edits_by_file: dict[str, list[DocRepairEdit]] = {}
    for edit in edits:
        edits_by_file.setdefault(edit.file, []).append(edit)

    patches: list[str] = []
    simulated_texts: dict[str, str] = {}
    for doc in sorted(ctx.doc_files()):
        if suffix(doc) == ".rst" and doc not in edits_by_file:
            continue
        text = ctx.read_text(doc)
        if text is None:
            continue
        if doc in edits_by_file:
            data = safe_read_bytes(root, doc)
            raw_text = data.decode("utf-8", errors="replace") if data is not None else text
            new_raw_text, file_patch, extra_manual = _apply_edits_to_text(
                raw_text, edits_by_file[doc], doc
            )
            if file_patch:
                patches.append(file_patch)
            simulated_texts[doc] = new_raw_text
            manual_items.extend(extra_manual)
        elif suffix(doc) != ".rst":
            simulated_texts[doc] = text

    manual_items = list(dict.fromkeys(manual_items))
    manual_items.sort(
        key=lambda m: (m.file, m.line or 0, m.kind, m.target, m.reason)
    )

    post_broken = _count_broken_links_in_docs(
        simulated_texts,
        ctx.repo_file_set(),
        ctx.repo_dirs(),
    )

    return DocRepairResult(
        applied=False,
        edits=tuple(edits),
        manual_review=tuple(manual_items),
        files_modified=(),
        patch="".join(patches),
        post_check_broken_links=post_broken,
    )


def apply_doc_repairs(
    root: Path,
    result: DocRepairResult,
    *,
    apply: bool = False,
) -> DocRepairResult:
    """Preview (``apply=False``) or write (``apply=True``) planned documentation edits.

    Strict read-only default: when ``apply`` is ``False``, this function never
    writes to disk. When ``apply`` is ``True``, every target file is validated
    via :func:`ctxproof.paths.repo_path` (existing non-symlink doc file inside
    ``root``), original CRLF/LF line endings are preserved, a unified diff is
    returned, and remaining broken links are re-verified after writing.
    """

    if not apply:
        if result.patch or not result.edits:
            return DocRepairResult(
                applied=False,
                edits=result.edits,
                manual_review=result.manual_review,
                files_modified=(),
                patch=result.patch,
                post_check_broken_links=result.post_check_broken_links,
            )
        # Dry-run simulation in memory when given edits without a prebuilt patch.
        edits_by_file: dict[str, list[DocRepairEdit]] = {}
        validated: dict[str, Path] = {}
        for edit in result.edits:
            norm, target = _validate_doc_target(root, edit.file)
            validated[norm] = target
            edits_by_file.setdefault(norm, []).append(edit)

        patches: list[str] = []
        simulated: dict[str, str] = {}
        extra_manual: list[DocManualItem] = []
        for norm in sorted(edits_by_file):
            raw_text = _read_utf8_doc(root, norm)
            new_raw_text, file_patch, unapplied = _apply_edits_to_text(
                raw_text, edits_by_file[norm], norm
            )
            if file_patch:
                patches.append(file_patch)
            simulated[norm] = new_raw_text
            extra_manual.extend(unapplied)

        cfg = _safe_load_config(root)
        docs, file_set, dir_set = _repo_snapshot_for_post_check(root, cfg)
        doc_texts: dict[str, str] = {}
        for doc in docs:
            if doc in simulated:
                doc_texts[doc] = simulated[doc]
            elif suffix(doc) != ".rst":
                data = safe_read_bytes(root, doc)
                if data is not None and b"\0" not in data[:8000]:
                    doc_texts[doc] = data.decode("utf-8", errors="replace")
        post_broken = _count_broken_links_in_docs(doc_texts, file_set, dir_set)
        merged_manual = _merge_manual_items(result.manual_review, extra_manual)
        return DocRepairResult(
            applied=False,
            edits=result.edits,
            manual_review=merged_manual,
            files_modified=(),
            patch="".join(patches),
            post_check_broken_links=post_broken,
        )

    # apply=True: validate EVERY target file atomically before writing anything.
    edits_by_file = {}
    targets_by_rel: dict[str, Path] = {}
    for edit in result.edits:
        norm, target = _validate_doc_target(root, edit.file)
        targets_by_rel[norm] = target
        edits_by_file.setdefault(norm, []).append(edit)

    prepared: list[tuple[str, Path, str, str]] = []
    patches = []
    extra_manual = []
    for norm in sorted(edits_by_file):
        raw_text = _read_utf8_doc(root, norm)
        new_raw_text, file_patch, unapplied = _apply_edits_to_text(
            raw_text, edits_by_file[norm], norm
        )
        extra_manual.extend(unapplied)
        if file_patch and new_raw_text != raw_text:
            prepared.append((norm, targets_by_rel[norm], new_raw_text, file_patch))
            patches.append(file_patch)

    files_modified: list[str] = []
    for norm, target, new_raw_text, _ in prepared:
        if is_reparse_or_symlink(target) or _has_symlink_component(root, norm):
            raise DocRepairError(f"documentation target became a symlink: {norm}")
        try:
            target.write_bytes(new_raw_text.encode("utf-8"))
        except OSError as exc:
            raise DocRepairError(f"cannot write documentation file '{norm}': {exc}") from exc
        files_modified.append(norm)

    cfg = _safe_load_config(root)
    docs, file_set, dir_set = _repo_snapshot_for_post_check(root, cfg)
    post_doc_texts: dict[str, str] = {}
    for doc in docs:
        if suffix(doc) == ".rst":
            continue
        data = safe_read_bytes(root, doc)
        if data is not None and b"\0" not in data[:8000]:
            post_doc_texts[doc] = data.decode("utf-8", errors="replace")
    post_broken = _count_broken_links_in_docs(post_doc_texts, file_set, dir_set)
    merged_manual = _merge_manual_items(result.manual_review, extra_manual)

    return DocRepairResult(
        applied=True,
        edits=result.edits,
        manual_review=merged_manual,
        files_modified=tuple(files_modified),
        patch="".join(patches),
        post_check_broken_links=post_broken,
    )


def _safe_load_config(root: Path) -> Config:
    try:
        return load_config(root)
    except Exception:
        return Config()


def _merge_manual_items(
    existing: tuple[DocManualItem, ...],
    extra: list[DocManualItem],
) -> tuple[DocManualItem, ...]:
    if not extra:
        return existing
    merged = list(dict.fromkeys([*existing, *extra]))
    merged.sort(key=lambda m: (m.file, m.line or 0, m.kind, m.target, m.reason))
    return tuple(merged)


def _md_text(value: object) -> str:
    return (
        clean_inline(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
    )


def _md_code(value: object) -> str:
    cleaned = clean_inline(value).replace("<", "&lt;").replace(">", "&gt;")
    longest = 0
    current = 0
    for ch in cleaned:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    fence = "`" * (longest + 1)
    if (
        cleaned.startswith("`")
        or cleaned.endswith("`")
        or cleaned.startswith(" ")
        or cleaned.endswith(" ")
    ):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _md_fence(content: str, language: str = "diff") -> str:
    longest = 2
    current = 0
    for ch in content:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    fence = "`" * (longest + 1)
    body = content.rstrip("\n")
    return f"{fence}{language}\n{body}\n{fence}"


def render_doc_repair(res: DocRepairResult, fmt: str = "text") -> str:
    """Render a :class:`DocRepairResult` as ``text``, ``diff``, ``json``, or ``markdown``."""

    if fmt == "json":
        return json.dumps(res.to_dict(), indent=2, ensure_ascii=False, allow_nan=False) + "\n"

    if fmt == "diff":
        if not res.patch:
            return ""
        return res.patch if res.patch.endswith("\n") else res.patch + "\n"

    if fmt == "text":
        mode = "applied" if res.applied else "dry-run"
        lines = [
            f"ctxproof doc-repair ({mode})",
            "",
            f"  Applied:                 {'yes' if res.applied else 'no'}",
            f"  Edits:                   {len(res.edits)}",
            f"  Manual review:           {len(res.manual_review)}",
            f"  Files modified:          {len(res.files_modified)}",
            f"  Post-check broken links: {res.post_check_broken_links}",
            "",
        ]
        if res.edits:
            lines.append("Edits:")
            for edit in res.edits:
                lines.append(
                    f"  {clean_inline(edit.file)}:{edit.line}  [{clean_inline(edit.kind)}] "
                    f"({clean_inline(edit.confidence)})  "
                    f"{clean_inline(edit.old_text)} -> {clean_inline(edit.new_text)}"
                )
                lines.append(f"    {clean_inline(edit.reason)}")
            lines.append("")
        else:
            lines.append("No automatic edits.")
            lines.append("")

        if res.manual_review:
            lines.append("Manual review:")
            for item in res.manual_review:
                loc = (
                    f"{clean_inline(item.file)}:{item.line}"
                    if item.line is not None
                    else clean_inline(item.file)
                )
                lines.append(
                    f"  {loc}  [{clean_inline(item.kind)}]  {clean_inline(item.target)}"
                )
                lines.append(f"    {clean_inline(item.reason)}")
            lines.append("")

        if res.files_modified:
            lines.append("Files modified:")
            for rel in res.files_modified:
                lines.append(f"  - {clean_inline(rel)}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    if fmt == "markdown":
        mode = "applied" if res.applied else "dry-run"
        lines = [
            "# ctxproof doc-repair",
            "",
            f"**Mode:** `{mode}` · **Edits:** `{len(res.edits)}` · "
            f"**Manual review:** `{len(res.manual_review)}` · "
            f"**Files modified:** `{len(res.files_modified)}` · "
            f"**Post-check broken links:** `{res.post_check_broken_links}`",
            "",
            "## Edits",
            "",
        ]
        if res.edits:
            lines.extend(
                [
                    "| Location | Kind | Confidence | Old | New | Reason |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for edit in res.edits:
                loc = f"{clean_inline(edit.file)}:{edit.line}"
                esc = "\\|"
                c_loc = _md_code(loc).replace("|", esc)
                c_kind = _md_code(edit.kind).replace("|", esc)
                c_conf = _md_code(edit.confidence).replace("|", esc)
                c_old = _md_code(edit.old_text).replace("|", esc)
                c_new = _md_code(edit.new_text).replace("|", esc)
                lines.append(
                    f"| {c_loc} | {c_kind} | {c_conf} | {c_old} | {c_new} | {_md_text(edit.reason)} |"
                )
        else:
            lines.append("No automatic edits.")
        lines.extend(["", "## Manual review", ""])
        if res.manual_review:
            for item in res.manual_review:
                loc = (
                    f"{clean_inline(item.file)}:{item.line}"
                    if item.line is not None
                    else clean_inline(item.file)
                )
                lines.append(
                    f"- {_md_code(loc)} (`{clean_inline(item.kind)}`) "
                    f"{_md_code(item.target)}: {_md_text(item.reason)}"
                )
        else:
            lines.append("No manual review items.")
        if res.patch:
            lines.extend(["", "## Patch", "", _md_fence(res.patch, "diff")])
        return "\n".join(lines).rstrip() + "\n"

    raise ValueError(f"unknown format: {fmt}")


__all__ = [
    "DocManualItem",
    "DocRepairEdit",
    "DocRepairError",
    "DocRepairResult",
    "apply_doc_repairs",
    "plan_doc_repairs",
    "render_doc_repair",
]
