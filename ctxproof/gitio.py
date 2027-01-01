"""Git integration: read-only diff collection and repository file listing."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .diffparse import parse_unified_diff
from .model import ChangeSet, FileChange, Line
from .paths import is_excluded

_DIFF_OPTIONS: tuple[str, ...] = (
    "-c",
    "core.quotepath=false",
    "diff",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--unified=0",
    "--find-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)

MAX_UNTRACKED_BYTES = 2 * 1024 * 1024


class GitError(Exception):
    """Raised when git is unavailable or a git command fails."""


def _try_git(
    root: Path, args: list[str], *, input_bytes: bytes | None = None
) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git executable not found; install git and retry") from exc
    except OSError as exc:
        raise GitError(f"cannot run git: {exc}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def run_git(root: Path, args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    """Run a git command in ``root`` and return stdout, raising GitError on failure."""

    code, out, err = _try_git(root, args, input_bytes=input_bytes)
    if code != 0:
        detail = err.decode("utf-8", errors="replace").strip()
        raise GitError(detail or f"git {' '.join(args)} failed with exit code {code}")
    return out


def find_repo_root(start: Path) -> Path:
    """Return the working-tree root of the git repository containing ``start``."""

    if not start.exists():
        raise GitError(f"path not found: {start}")
    if not start.is_dir():
        raise GitError(f"not a directory: {start}")
    code, out, _ = _try_git(start, ["rev-parse", "--show-toplevel"])
    if code != 0:
        raise GitError(f"not inside a git working tree: {start}")
    text = out.decode("utf-8", errors="replace").strip()
    if not text:
        raise GitError(f"not inside a git working tree: {start}")
    return Path(text)


def _head_exists(root: Path) -> bool:
    code, _, _ = _try_git(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    return code == 0


def _empty_tree(root: Path) -> str:
    out = run_git(root, ["hash-object", "-t", "tree", "--stdin"], input_bytes=b"")
    tree = out.decode("ascii", errors="replace").strip()
    if not tree:
        raise GitError("git could not compute the empty tree object")
    return tree


def _untracked_changes(root: Path, excludes: tuple[str, ...]) -> list[FileChange]:
    out = run_git(root, ["ls-files", "--others", "--exclude-standard", "-z"])
    changes: list[FileChange] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="replace").replace("\\", "/")
        if is_excluded(rel, excludes):
            continue
        target = root.joinpath(*rel.split("/"))
        try:
            if not target.is_file():
                continue
            if target.stat().st_size > MAX_UNTRACKED_BYTES:
                changes.append(FileChange(path=rel, status="added", binary=True))
                continue
            data = target.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8000]:
            changes.append(FileChange(path=rel, status="added", binary=True))
            continue
        text = data.decode("utf-8", errors="replace")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        added = [
            Line(number, line[:-1] if line.endswith("\r") else line)
            for number, line in enumerate(lines, start=1)
        ]
        changes.append(FileChange(path=rel, status="added", added=added))
    return changes


def _diff_text(root: Path, extra_args: list[str]) -> str:
    out = run_git(root, [*_DIFF_OPTIONS, *extra_args])
    return out.decode("utf-8", errors="replace")


def collect_changes(
    root: Path,
    *,
    staged: bool = False,
    base: str | None = None,
    range_spec: str | None = None,
    excludes: tuple[str, ...] = (),
) -> ChangeSet:
    """Collect the changes for the requested diff mode."""

    selected = sum(bool(option) for option in (staged, base, range_spec))
    if selected > 1:
        raise GitError("choose only one of --staged, --base or --range")

    has_head = _head_exists(root)
    include_untracked = False

    if staged:
        if has_head:
            text = _diff_text(root, ["--cached"])
            label = "staged changes vs HEAD"
        else:
            text = _diff_text(root, ["--cached", _empty_tree(root)])
            label = "staged changes vs empty tree"
        mode = "staged"
    elif range_spec:
        try:
            text = _diff_text(root, [range_spec])
        except GitError as exc:
            raise GitError(f"invalid --range '{range_spec}': {exc}") from exc
        mode = "range"
        label = f"commit range {range_spec}"
    elif base:
        code, out, _ = _try_git(root, ["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"])
        if code != 0:
            raise GitError(f"cannot resolve base ref: {base}")
        if not has_head:
            raise GitError("--base requires at least one commit (HEAD is missing)")
        code, mb_out, _ = _try_git(root, ["merge-base", base, "HEAD"])
        merge_base = mb_out.decode("ascii", errors="replace").strip()
        if code != 0 or not merge_base:
            raise GitError(f"no common ancestor between '{base}' and HEAD")
        short = merge_base[:12]
        try:
            text = _diff_text(root, [merge_base])
        except GitError as exc:
            raise GitError(f"cannot diff against merge-base {short}: {exc}") from exc
        mode = "base"
        label = f"merge-base with {base} ({short}) \u2192 working tree"
        include_untracked = True
    else:
        if has_head:
            text = _diff_text(root, ["HEAD"])
            label = "working tree vs HEAD"
        else:
            text = _diff_text(root, [_empty_tree(root)])
            label = "working tree vs empty tree"
        mode = "worktree"
        include_untracked = True

    files = [change for change in parse_unified_diff(text) if not is_excluded(change.path, excludes)]
    if include_untracked:
        files.extend(_untracked_changes(root, excludes))
    return ChangeSet(files=files, mode=mode, label=label)


def list_repo_files(root: Path) -> list[str]:
    """Return existing repository files (tracked and untracked, gitignore-aware)."""

    out = run_git(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    seen: set[str] = set()
    result: list[str] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="replace").replace("\\", "/")
        if rel in seen:
            continue
        seen.add(rel)
        if (root / rel).is_file():
            result.append(rel)
    return result
