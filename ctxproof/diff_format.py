"""Diff-scoped formatting engine with read-only defaults and external tool boundaries.

Provides a zero-dependency ``builtin`` formatter scoped strictly to the added
lines reported by :meth:`ctxproof.model.ChangeSet.added_lines_by_path` (plus
missing trailing newlines at EOF on modified text files), alongside a gated
wrapper for allowlisted external formatters executed via :mod:`ctxproof.execsec`.

Markdown hard line breaks (two trailing spaces ``"  "`` following non-whitespace
characters in ``.md``, ``.markdown``, and ``.mdx`` files) are preserved
intentionally. Tab-native files (Makefiles, ``.mk``/``.mak``, ``.tsv``/``.tab``,
``.go``, ``go.mod``/``go.sum``, and patch files) are never altered by tab-to-space
normalization.
"""

from __future__ import annotations

import difflib
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import __version__, execsec
from .budgets import DEFAULT_BUDGET
from .config import Config
from .execsec import ExecutionPolicy, ExecutionResult, ExecutionSecurityError, sanitize_single_line
from .model import ChangeSet, FileChange
from .paths import is_excluded, posix, repo_path, safe_read_bytes, suffix
from .textsafe import clean_inline

ALLOWLISTED_FORMATTERS: tuple[str, ...] = (
    "builtin",
    "ruff",
    "black",
    "prettier",
    "gofmt",
    "rustfmt",
)

_MARKDOWN_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".mdx"})
_TAB_ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {".mk", ".mak", ".tsv", ".tab", ".go", ".diff", ".patch"}
)
_TAB_ALLOWED_FILENAMES: frozenset[str] = frozenset(
    {"makefile", "gnumakefile", "bsdmakefile", "go.mod", "go.sum"}
)
_TSV_EXTENSIONS: frozenset[str] = frozenset({".tsv", ".tab"})
_STRICT_SPACE_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".pyi", ".pyw", ".yaml", ".yml", ".json", ".jsonc"}
)
_TWO_SPACE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".jsonc",
        ".md",
        ".markdown",
        ".mdx",
        ".html",
        ".htm",
        ".xml",
        ".css",
        ".scss",
        ".less",
    }
)

_EXTERNAL_EXTENSIONS: dict[str, frozenset[str]] = {
    "ruff": frozenset({".py", ".pyi", ".pyw"}),
    "black": frozenset({".py", ".pyi"}),
    "prettier": frozenset(
        {
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            ".ts",
            ".tsx",
            ".mts",
            ".cts",
            ".css",
            ".scss",
            ".less",
            ".html",
            ".json",
            ".jsonc",
            ".yaml",
            ".yml",
            ".md",
            ".mdx",
        }
    ),
    "gofmt": frozenset({".go"}),
    "rustfmt": frozenset({".rs"}),
}

_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_RUSTFMT_DIFF_RE = re.compile(r"^Diff in (.+?) at line (\d+):$")
_FORMAT_OUTPUT_CHOICES: tuple[str, ...] = ("text", "diff", "json", "markdown")


@dataclass(frozen=True)
class FormatIssue:
    """Single formatting issue within the inspected diff scope."""

    file: str
    line: int
    rule: str  # "trailing_whitespace" | "mixed_tabs_indent" | "missing_final_newline" | "external_formatter"
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "rule": self.rule,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DiffFormatResult:
    """Structured outcome of a diff-scoped formatting check or apply pass."""

    tool: str
    applied: bool
    clean: bool
    files_checked: tuple[str, ...]
    files_modified: tuple[str, ...]
    issues: tuple[FormatIssue, ...]
    patch: str
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": self.tool,
            "applied": self.applied,
            "clean": self.clean,
            "files_checked": list(self.files_checked),
            "files_modified": list(self.files_modified),
            "issues": [issue.to_dict() for issue in self.issues],
            "patch": self.patch,
            "notes": list(self.notes),
        }


def _split_lines_keep_eol(text: str) -> list[tuple[str, str]]:
    """Split ``text`` strictly on LF into ``(body, eol)`` pairs preserving CRLF vs LF."""

    if not text:
        return []
    parts = text.split("\n")
    has_trailing_lf = parts[-1] == ""
    if has_trailing_lf:
        parts.pop()
    result: list[tuple[str, str]] = []
    last_idx = len(parts) - 1
    for idx, raw in enumerate(parts):
        if idx == last_idx and not has_trailing_lf:
            result.append((raw, ""))
        elif raw.endswith("\r"):
            result.append((raw[:-1], "\r\n"))
        else:
            result.append((raw, "\n"))
    return result


def _format_hunk_range(start_zero: int, length: int) -> str:
    if length == 0:
        return f"{start_zero},0"
    start = start_zero + 1
    if length == 1:
        return str(start)
    return f"{start},{length}"


def _emit_diff_line(out: list[str], prefix: str, raw_line: str) -> None:
    if raw_line.endswith("\n"):
        out.append(f"{prefix}{raw_line}")
    else:
        out.append(f"{prefix}{raw_line}\n\\ No newline at end of file\n")


def _build_unified_diff(rel: str, old_text: str, new_text: str) -> str:
    """Produce a standard unified diff with explicit no-newline-at-EOF markers."""

    if old_text == new_text:
        return ""
    old_lines = [body + eol for body, eol in _split_lines_keep_eol(old_text)]
    new_lines = [body + eol for body, eol in _split_lines_keep_eol(new_text)]
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    groups = list(matcher.get_grouped_opcodes(3))
    if not groups:
        return ""
    out = [f"--- a/{rel}\n", f"+++ b/{rel}\n"]
    for group in groups:
        i1, i2 = group[0][1], group[-1][2]
        j1, j2 = group[0][3], group[-1][4]
        old_range = _format_hunk_range(i1, i2 - i1)
        new_range = _format_hunk_range(j1, j2 - j1)
        out.append(f"@@ -{old_range} +{new_range} @@\n")
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                for line in old_lines[a1:a2]:
                    _emit_diff_line(out, " ", line)
                continue
            if tag in ("replace", "delete"):
                for line in old_lines[a1:a2]:
                    _emit_diff_line(out, "-", line)
            if tag in ("replace", "insert"):
                for line in new_lines[b1:b2]:
                    _emit_diff_line(out, "+", line)
    return "".join(out)


def _is_tab_allowed_file(rel: str) -> bool:
    name = PurePosixPath(rel).name.lower()
    if name in _TAB_ALLOWED_FILENAMES:
        return True
    return suffix(rel) in _TAB_ALLOWED_EXTENSIONS


def _infer_tab_width(lines: list[tuple[str, str]], rel: str, added_lines: set[int]) -> int:
    ext = suffix(rel)
    if ext in _TWO_SPACE_EXTENSIONS:
        return 2
    space_widths: list[int] = []
    for idx, (body, _) in enumerate(lines, start=1):
        if idx in added_lines or not body.strip(" \t"):
            continue
        leading = body[: len(body) - len(body.lstrip(" \t"))]
        if leading and "\t" not in leading:
            space_widths.append(len(leading))
    if not space_widths:
        for body, _ in lines:
            if not body.strip(" \t"):
                continue
            leading = body[: len(body) - len(body.lstrip(" \t"))]
            if leading and "\t" not in leading:
                space_widths.append(len(leading))
    if space_widths and min(space_widths) == 2 and all(w % 2 == 0 for w in space_widths):
        return 2
    return 4


def _file_prefers_spaces(lines: list[tuple[str, str]], rel: str, added_lines: set[int]) -> bool:
    if suffix(rel) in _STRICT_SPACE_EXTENSIONS:
        return True
    space_lines = 0
    tab_lines = 0
    for idx, (body, _) in enumerate(lines, start=1):
        if idx in added_lines or not body.strip(" \t"):
            continue
        leading = body[: len(body) - len(body.lstrip(" \t"))]
        if not leading:
            continue
        if "\t" not in leading:
            space_lines += 1
        elif " " not in leading:
            tab_lines += 1
    if tab_lines > 0 and space_lines == 0:
        return False
    return space_lines > 0


def _strip_trailing_ws(body: str, rel: str) -> str:
    ext = suffix(rel)
    if ext in _TSV_EXTENSIONS:
        return body
    if ext in _MARKDOWN_EXTENSIONS:
        if not body.strip(" \t"):
            return ""
        # Preserve an intentional CommonMark two-space hard line break (`text  `).
        if body.endswith("  ") and len(body) >= 3 and body[-3] not in (" ", "\t"):
            return body
        return body.rstrip(" \t")
    return body.rstrip(" \t")


def _preferred_eol(lines: list[tuple[str, str]]) -> str:
    crlf_count = sum(1 for _, eol in lines if eol == "\r\n")
    lf_count = sum(1 for _, eol in lines if eol == "\n")
    if crlf_count > 0 and lf_count == 0:
        return "\r\n"
    return "\n"


def _collect_eligible_changes(
    root: Path,
    changes: ChangeSet,
    config: Config | None,
) -> tuple[list[tuple[str, FileChange, Path, set[int]]], list[str]]:
    """Resolve and containment-check eligible non-binary, non-deleted changed files."""

    raw_added_map = changes.added_lines_by_path()
    added_by_path: dict[str, set[int]] = {}
    for raw_path, line_nos in raw_added_map.items():
        norm = posix(raw_path)
        added_by_path.setdefault(norm, set()).update(line_nos)

    seen: set[str] = set()
    eligible: list[tuple[str, FileChange, Path, set[int]]] = []
    notes: list[str] = []

    for change in sorted(changes.files, key=lambda item: posix(item.path)):
        rel = posix(change.path)
        if rel in seen:
            continue
        seen.add(rel)

        if change.is_deleted:
            continue
        if change.binary:
            notes.append(f"skipped binary file: {clean_inline(rel)}")
            continue
        if config is not None and is_excluded(rel, config.exclude):
            continue
        if "\n" in rel or "\r" in rel or "\0" in rel:
            notes.append(f"skipped unsafe path: {clean_inline(rel)}")
            continue

        added_lines = added_by_path.get(rel, set())
        if not added_lines:
            continue

        target = repo_path(root, rel)
        if target is None:
            notes.append(f"skipped path outside repository: {clean_inline(rel)}")
            continue
        if not target.is_file():
            continue

        eligible.append((rel, change, target, added_lines))

    return eligible, notes


def _read_utf8_text(root: Path, rel: str) -> tuple[str | None, str | None]:
    """Safely read UTF-8 text from ``rel``; return ``(text, skip_note)``."""

    data = safe_read_bytes(root, rel, max_bytes=DEFAULT_BUDGET.max_file_bytes)
    if data is None:
        return None, f"skipped unreadable or oversized file: {clean_inline(rel)}"
    if b"\0" in data[:8000]:
        return None, f"skipped binary file: {clean_inline(rel)}"
    try:
        return data.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError:
        return None, f"skipped non-UTF-8 file: {clean_inline(rel)}"


def _run_builtin_format(
    root: Path,
    eligible: list[tuple[str, FileChange, Path, set[int]]],
    initial_notes: list[str],
    *,
    apply: bool,
) -> DiffFormatResult:
    files_checked: list[str] = []
    files_modified: list[str] = []
    issues: list[FormatIssue] = []
    patches: list[str] = []
    notes = list(initial_notes)
    fixed_count = 0

    for rel, _change, _target, added_lines in eligible:
        orig_text, skip_note = _read_utf8_text(root, rel)
        if orig_text is None:
            if skip_note:
                notes.append(skip_note)
            continue

        files_checked.append(rel)
        lines = _split_lines_keep_eol(orig_text)
        if not lines:
            continue

        tab_allowed = _is_tab_allowed_file(rel)
        file_prefers_spaces = False if tab_allowed else _file_prefers_spaces(lines, rel, added_lines)
        tab_width = _infer_tab_width(lines, rel, added_lines)

        new_lines: list[tuple[str, str]] = []
        file_issues: list[FormatIssue] = []

        for line_no, (body, eol) in enumerate(lines, start=1):
            if line_no not in added_lines:
                new_lines.append((body, eol))
                continue

            updated_body = body
            content_part = updated_body.strip(" \t")

            # 1. Mixed leading tabs/spaces (only on non-blank lines for space-indented files).
            if content_part and not tab_allowed:
                leading = updated_body[: len(updated_body) - len(updated_body.lstrip(" \t"))]
                has_mixed = " " in leading and "\t" in leading
                has_stray_tab = "\t" in leading and file_prefers_spaces
                if has_mixed or has_stray_tab:
                    file_issues.append(
                        FormatIssue(
                            file=rel,
                            line=line_no,
                            rule="mixed_tabs_indent",
                            detail="mixed tabs/spaces indentation on changed line",
                        )
                    )
                    rest = updated_body[len(leading) :]
                    updated_body = leading.expandtabs(tab_width) + rest

            # 2. Trailing whitespace on changed lines.
            stripped_body = _strip_trailing_ws(updated_body, rel)
            if stripped_body != updated_body:
                file_issues.append(
                    FormatIssue(
                        file=rel,
                        line=line_no,
                        rule="trailing_whitespace",
                        detail="trailing whitespace on changed line",
                    )
                )
                updated_body = stripped_body

            new_lines.append((updated_body, eol))

        # 3. Missing final newline at EOF on files modified in the diff.
        last_body, last_eol = new_lines[-1]
        if last_eol == "":
            eof_eol = _preferred_eol(lines)
            new_lines[-1] = (last_body, eof_eol)
            file_issues.append(
                FormatIssue(
                    file=rel,
                    line=len(new_lines),
                    rule="missing_final_newline",
                    detail="missing trailing newline at end of file",
                )
            )

        updated_text = "".join(body + eol for body, eol in new_lines)
        if updated_text != orig_text:
            diff_text = _build_unified_diff(rel, orig_text, updated_text)
            if diff_text:
                patches.append(diff_text)
            if apply:
                # Re-validate containment immediately before writing bytes to disk.
                write_target = repo_path(root, rel)
                if write_target is None:
                    notes.append(f"refused write outside repository: {clean_inline(rel)}")
                    issues.extend(file_issues)
                    continue
                write_target.write_bytes(updated_text.encode("utf-8"))
                files_modified.append(rel)
                fixed_count += len(file_issues)
            else:
                issues.extend(file_issues)
        else:
            issues.extend(file_issues)

    if apply and fixed_count > 0:
        notes.append(
            f"applied {fixed_count} formatting fix(es) across {len(files_modified)} file(s)"
        )

    issues.sort(key=lambda item: (item.file, item.line, item.rule, item.detail))
    combined_patch = "".join(patches)
    return DiffFormatResult(
        tool="builtin",
        applied=bool(apply),
        clean=not issues,
        files_checked=tuple(files_checked),
        files_modified=tuple(files_modified),
        issues=tuple(issues),
        patch=combined_patch,
        notes=tuple(notes),
    )


def _run_controlled_command(
    command: list[str] | tuple[str, ...],
    root: Path,
    execution_policy: ExecutionPolicy,
) -> ExecutionResult:
    runner = getattr(execsec, "run_controlled_command", None) or execsec.execute_command
    return runner(command, root, execution_policy)


def _resolve_tool_executable(tool: str, execution_policy: ExecutionPolicy) -> str:
    exe = shutil.which(tool)
    if not exe:
        raise ExecutionSecurityError(f"formatter executable '{tool}' not found on PATH")
    if execution_policy.allowed_command_prefixes:
        for prefix in execution_policy.allowed_command_prefixes:
            if prefix and prefix[0] == tool:
                return tool
    return exe


def _safe_cli_rel_path(rel: str) -> str:
    return f"./{rel}" if rel.startswith("-") else rel


def _match_repo_file(raw_token: str, root: Path, candidates: tuple[str, ...]) -> str | None:
    cleaned = raw_token.strip().strip('"').strip("'")
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    norm = posix(cleaned)
    while norm.startswith("./"):
        norm = norm[2:]
    if norm in candidates:
        return norm
    try:
        root_resolved = root.resolve()
        rel_resolved = posix(str(Path(cleaned).resolve().relative_to(root_resolved)))
        if rel_resolved in candidates:
            return rel_resolved
    except (OSError, ValueError):
        pass
    for cand in candidates:
        if norm.endswith("/" + cand) or norm == cand:
            return cand
    return None


def _parse_external_diff_issues(
    output: str,
    root: Path,
    candidates: tuple[str, ...],
    tool: str,
) -> list[FormatIssue]:
    issues: list[FormatIssue] = []
    seen: set[tuple[str, int, str]] = set()
    current_file: str | None = None

    for raw in output.splitlines():
        line = raw.rstrip("\r")
        rust_match = _RUSTFMT_DIFF_RE.match(line)
        if rust_match:
            matched = _match_repo_file(rust_match.group(1), root, candidates) or (
                candidates[0] if candidates else posix(rust_match.group(1))
            )
            line_no = max(1, int(rust_match.group(2)))
            key = (matched, line_no, "external_formatter")
            if key not in seen:
                seen.add(key)
                issues.append(
                    FormatIssue(
                        file=matched,
                        line=line_no,
                        rule="external_formatter",
                        detail=f"formatting change required by {tool}",
                    )
                )
            continue

        if line.startswith("+++ ") or line.startswith("--- "):
            candidate = _match_repo_file(line[4:], root, candidates)
            if candidate is not None:
                current_file = candidate
            continue

        hunk = _DIFF_HUNK_RE.match(line)
        if hunk and current_file is not None:
            line_no = max(1, int(hunk.group(1)))
            key = (current_file, line_no, "external_formatter")
            if key not in seen:
                seen.add(key)
                issues.append(
                    FormatIssue(
                        file=current_file,
                        line=line_no,
                        rule="external_formatter",
                        detail=f"formatting change required by {tool}",
                    )
                )

    if not issues:
        for cand in candidates:
            if cand in output or cand.replace("/", "\\") in output:
                issues.append(
                    FormatIssue(
                        file=cand,
                        line=1,
                        rule="external_formatter",
                        detail=f"formatting change required by {tool}",
                    )
                )
    if not issues and candidates:
        issues.append(
            FormatIssue(
                file=candidates[0],
                line=1,
                rule="external_formatter",
                detail=f"formatting check failed under {tool}",
            )
        )
    return issues


def _run_external_format(
    root: Path,
    tool: str,
    eligible: list[tuple[str, FileChange, Path, set[int]]],
    initial_notes: list[str],
    *,
    apply: bool,
    execution_policy: ExecutionPolicy,
) -> DiffFormatResult:
    allowed_exts = _EXTERNAL_EXTENSIONS[tool]
    notes = list(initial_notes)
    target_rels: list[str] = []

    for rel, _change, _target, _added_lines in eligible:
        if suffix(rel) not in allowed_exts:
            continue
        data = safe_read_bytes(root, rel, max_bytes=DEFAULT_BUDGET.max_file_bytes)
        if data is None or b"\0" in data[:8000]:
            notes.append(f"skipped binary or unreadable file: {clean_inline(rel)}")
            continue
        target_rels.append(rel)

    if not target_rels:
        notes.append(f"no eligible changed files for formatter '{tool}'")
        return DiffFormatResult(
            tool=tool,
            applied=bool(apply),
            clean=True,
            files_checked=(),
            files_modified=(),
            issues=(),
            patch="",
            notes=tuple(notes),
        )

    exe_arg = _resolve_tool_executable(tool, execution_policy)
    cli_files = [_safe_cli_rel_path(rel) for rel in target_rels]
    candidates = tuple(target_rels)

    pre_snapshots: dict[str, bytes] = {}
    if apply:
        for rel in target_rels:
            raw = safe_read_bytes(root, rel, max_bytes=DEFAULT_BUDGET.max_file_bytes)
            if raw is not None:
                pre_snapshots[rel] = raw

    if tool == "ruff":
        cmd = (
            [exe_arg, "format", *cli_files]
            if apply
            else [exe_arg, "format", "--check", "--diff", *cli_files]
        )
    elif tool == "black":
        cmd = (
            [exe_arg, *cli_files]
            if apply
            else [exe_arg, "--check", "--diff", *cli_files]
        )
    elif tool == "prettier":
        cmd = (
            [exe_arg, "--write", *cli_files]
            if apply
            else [exe_arg, "--check", *cli_files]
        )
    elif tool == "gofmt":
        cmd = (
            [exe_arg, "-w", *cli_files]
            if apply
            else [exe_arg, "-d", *cli_files]
        )
    else:  # rustfmt
        cmd = (
            [exe_arg, *cli_files]
            if apply
            else [exe_arg, "--check", *cli_files]
        )

    exec_res = _run_controlled_command(cmd, root, execution_policy)

    if apply:
        files_modified: list[str] = []
        patches: list[str] = []
        for rel in target_rels:
            before = pre_snapshots.get(rel)
            after = safe_read_bytes(root, rel, max_bytes=DEFAULT_BUDGET.max_file_bytes)
            if before is None or after is None or before == after:
                continue
            files_modified.append(rel)
            before_text = before.decode("utf-8", errors="replace")
            after_text = after.decode("utf-8", errors="replace")
            diff_text = _build_unified_diff(rel, before_text, after_text)
            if diff_text:
                patches.append(diff_text)

        if exec_res.timed_out or exec_res.exit_code != 0:
            detail_raw = exec_res.stderr or exec_res.stdout or f"{tool} exited with status {exec_res.exit_code}"
            if exec_res.timed_out:
                detail_raw = f"{tool} timed out after {exec_res.timeout_seconds}s"
            issue = FormatIssue(
                file=candidates[0],
                line=1,
                rule="external_formatter",
                detail=sanitize_single_line(detail_raw),
            )
            return DiffFormatResult(
                tool=tool,
                applied=bool(files_modified),
                clean=False,
                files_checked=candidates,
                files_modified=tuple(files_modified),
                issues=(issue,),
                patch="".join(patches),
                notes=tuple(notes),
            )

        if files_modified:
            notes.append(f"formatted {len(files_modified)} file(s) with {tool}")
        return DiffFormatResult(
            tool=tool,
            applied=True,
            clean=True,
            files_checked=candidates,
            files_modified=tuple(files_modified),
            issues=(),
            patch="".join(patches),
            notes=tuple(notes),
        )

    # Read-only check mode (`apply=False`)
    if exec_res.timed_out:
        return DiffFormatResult(
            tool=tool,
            applied=False,
            clean=False,
            files_checked=candidates,
            files_modified=(),
            issues=(
                FormatIssue(
                    file=candidates[0],
                    line=1,
                    rule="external_formatter",
                    detail=f"{tool} timed out after {exec_res.timeout_seconds}s",
                ),
            ),
            patch="",
            notes=tuple(notes),
        )

    has_gofmt_diff = tool == "gofmt" and exec_res.exit_code == 0 and bool(exec_res.stdout.strip())
    is_format_diff = (
        has_gofmt_diff
        or (tool in {"ruff", "black", "prettier", "rustfmt"} and exec_res.exit_code == 1)
    )

    if exec_res.exit_code == 0 and not has_gofmt_diff:
        return DiffFormatResult(
            tool=tool,
            applied=False,
            clean=True,
            files_checked=candidates,
            files_modified=(),
            issues=(),
            patch="",
            notes=tuple(notes),
        )

    if is_format_diff:
        combined_out = exec_res.stdout if exec_res.stdout.strip() else exec_res.stderr
        parsed_issues = _parse_external_diff_issues(combined_out, root, candidates, tool)
        patch_out = exec_res.stdout if tool in {"ruff", "black", "gofmt", "rustfmt"} else ""
        if tool == "prettier":
            notes.append("prettier --check reports unformatted paths without a unified diff")
        return DiffFormatResult(
            tool=tool,
            applied=False,
            clean=False,
            files_checked=candidates,
            files_modified=(),
            issues=tuple(parsed_issues),
            patch=patch_out,
            notes=tuple(notes),
        )

    err_detail = sanitize_single_line(
        exec_res.stderr or exec_res.stdout or f"{tool} exited with status {exec_res.exit_code}"
    )
    return DiffFormatResult(
        tool=tool,
        applied=False,
        clean=False,
        files_checked=candidates,
        files_modified=(),
        issues=(
            FormatIssue(
                file=candidates[0],
                line=1,
                rule="external_formatter",
                detail=err_detail,
            ),
        ),
        patch="",
        notes=tuple(notes),
    )


def run_diff_format(
    root: Path,
    changes: ChangeSet,
    *,
    config: Config | None = None,
    tool: str = "builtin",
    apply: bool = False,
    allow_tools: bool = False,
    execution_policy: ExecutionPolicy | None = None,
) -> DiffFormatResult:
    """Check or apply formatting strictly scoped to changed lines in ``changes``.

    Defaults to ``tool="builtin"`` and ``apply=False`` (strictly read-only).
    External formatters require both ``allow_tools=True`` and an active
    ``execution_policy`` with ``allow_execution=True``.
    """

    if not isinstance(tool, str) or tool not in ALLOWLISTED_FORMATTERS:
        raise ValueError(
            f"unsupported formatter {tool!r}; allowed: {', '.join(ALLOWLISTED_FORMATTERS)}"
        )

    if tool != "builtin":
        if not allow_tools:
            raise ExecutionSecurityError(
                f"external formatter '{tool}' requires allow_tools=True"
            )
        if execution_policy is None or not execution_policy.allow_execution:
            raise ExecutionSecurityError(
                f"external formatter '{tool}' is disabled by execution_policy"
            )

    eligible, notes = _collect_eligible_changes(root, changes, config)
    if tool == "builtin":
        return _run_builtin_format(root, eligible, notes, apply=apply)

    assert execution_policy is not None
    return _run_external_format(
        root,
        tool,
        eligible,
        notes,
        apply=apply,
        execution_policy=execution_policy,
    )


def _md_escape(value: object) -> str:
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
    if cleaned.startswith(("`", " ")) or cleaned.endswith(("`", " ")):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _md_table_code(value: object) -> str:
    return _md_code(value).replace("|", "\\|")


def _safe_markdown_fence(body: str) -> str:
    longest = 2
    current = 0
    for ch in body:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return "`" * (longest + 1)


def render_diff_format(res: DiffFormatResult, fmt: str = "text") -> str:
    """Render a :class:`DiffFormatResult` in ``text``, ``diff``, ``json``, or ``markdown``."""

    if fmt not in _FORMAT_OUTPUT_CHOICES:
        raise ValueError(
            f"unsupported output format {fmt!r}; choose from: {', '.join(_FORMAT_OUTPUT_CHOICES)}"
        )

    if fmt == "json":
        return json.dumps(res.to_dict(), indent=2, ensure_ascii=False) + "\n"

    if fmt == "diff":
        if not res.patch:
            return ""
        return res.patch if res.patch.endswith("\n") else res.patch + "\n"

    if fmt == "markdown":
        status = "CLEAN" if res.clean else "ISSUES"
        mode = "apply" if res.applied else "check"
        lines = [
            "# ctxproof diff-format",
            "",
            f"**Tool:** `{clean_inline(res.tool)}` \u00b7 **Mode:** `{mode}` "
            f"\u00b7 **Status:** `{status}`",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Files checked | {len(res.files_checked)} |",
            f"| Files modified | {len(res.files_modified)} |",
            f"| Issues | {len(res.issues)} |",
            "",
        ]
        if res.files_modified:
            lines.extend(["## Modified files", ""])
            for path in res.files_modified:
                lines.append(f"- {_md_code(path)}")
            lines.append("")
        lines.extend(["## Issues", ""])
        if not res.issues:
            lines.append("No formatting issues found in changed lines.")
            lines.append("")
        else:
            lines.extend(["| File | Line | Rule | Detail |", "|---|---|---|---|"])
            for issue in res.issues:
                lines.append(
                    f"| {_md_table_code(issue.file)} | {issue.line} "
                    f"| `{clean_inline(issue.rule)}` | {_md_escape(issue.detail)} |"
                )
            lines.append("")
        if res.notes:
            lines.extend(["## Notes", ""])
            for note in res.notes:
                lines.append(f"- {_md_escape(note)}")
            lines.append("")
        if res.patch:
            fence = _safe_markdown_fence(res.patch)
            lines.extend(["## Patch", "", f"{fence}diff", res.patch.rstrip("\n"), fence, ""])
        return "\n".join(lines).rstrip() + "\n"

    # text
    mode = "apply" if res.applied else "check (read-only)"
    status = "CLEAN" if res.clean else f"ISSUES ({len(res.issues)})"
    lines = [
        f"ctxproof v{__version__} \u00b7 diff-format ({clean_inline(res.tool)})",
        "",
        f"  Mode      {mode}",
        f"  Checked   {len(res.files_checked)} file(s)",
        f"  Modified  {len(res.files_modified)} file(s)",
        f"  Status    {status}",
        "",
    ]
    if res.files_modified:
        lines.append("  Modified files:")
        for path in res.files_modified:
            lines.append(f"    - {clean_inline(path)}")
        lines.append("")
    if res.issues:
        lines.append("  Issues:")
        for issue in res.issues:
            lines.append(
                f"    [{clean_inline(issue.rule)}] "
                f"{clean_inline(issue.file)}:{issue.line}  {clean_inline(issue.detail)}"
            )
        lines.append("")
    elif res.clean:
        lines.append("  No formatting issues found in changed lines.")
        lines.append("")
    if res.notes:
        lines.append("  Notes:")
        for note in res.notes:
            lines.append(f"    - {clean_inline(note)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
