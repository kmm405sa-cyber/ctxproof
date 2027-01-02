"""Git integration: hardened read-only diff collection, state provenance, and submodules."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from .budgets import DEFAULT_BUDGET, BudgetTracker
from .diffparse import parse_unified_diff
from .model import ChangeSet, FileChange, Line
from .paths import is_excluded, repo_path, safe_read_bytes

GIT_TIMEOUT_SECONDS = 60
MAX_GIT_OUTPUT_BYTES = DEFAULT_BUDGET.max_diff_bytes
MAX_GIT_STDERR_BYTES = 64 * 1024
MAX_UNTRACKED_BYTES = DEFAULT_BUDGET.max_file_bytes

# Variables that can redirect git away from the target repository, inject
# configuration, or launch external helpers. They are removed from the child
# environment so the inspected repository is always the one in `cwd`.
_STRIPPED_GIT_ENV: frozenset[str] = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CEILING_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_PAGER",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
    }
)

# Extra read-only config guards prepended to git invocations so hostile local
# .git/config entries cannot start background fsmonitor daemons or external diff tools.
_HARDENED_GIT_CONFIG: tuple[str, ...] = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "core.quotepath=false",
    "-c",
    "protocol.file.allow=never",
)

_DIFF_OPTIONS: tuple[str, ...] = (
    "diff",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--unified=0",
    "--find-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)


class GitError(Exception):
    """Raised when git is unavailable or a git command fails."""


def git_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Return a child environment for git with redirecting/helper variables removed."""

    env = dict(os.environ if base is None else base)
    for name in list(env):
        if name in _STRIPPED_GIT_ENV:
            del env[name]
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_PAGER"] = "cat"
    return env


def _isolated_git_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Extend :func:`git_env` with isolated global/system gitconfig at spawn time."""

    env = git_env(base)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _try_git(
    root: Path, args: list[str], *, input_bytes: bytes | None = None
) -> tuple[int, bytes, bytes]:
    """Run git with a timeout, sanitized environment, config isolation, and bounded capture."""

    with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
        try:
            proc = subprocess.Popen(
                ["git", *_HARDENED_GIT_CONFIG, *args],
                cwd=str(root),
                stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=out_file,
                stderr=err_file,
                env=_isolated_git_env(),
            )
        except FileNotFoundError as exc:
            raise GitError("git executable not found; install git and retry") from exc
        except OSError as exc:
            raise GitError(f"cannot run git: {exc}") from exc
        try:
            proc.communicate(input=input_bytes, timeout=GIT_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.communicate()
            raise GitError(
                f"git {' '.join(args[:2])} timed out after {GIT_TIMEOUT_SECONDS}s"
            ) from exc
        out_file.seek(0)
        out = out_file.read(MAX_GIT_OUTPUT_BYTES + 1)
        err_file.seek(0)
        err = err_file.read(MAX_GIT_STDERR_BYTES)
    return proc.returncode, out, err


def run_git(root: Path, args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    """Run a git command in ``root`` and return stdout, raising GitError on failure."""

    code, out, err = _try_git(root, args, input_bytes=input_bytes)
    if code != 0:
        detail = err.decode("utf-8", errors="replace").strip()
        raise GitError(detail or f"git {' '.join(args)} failed with exit code {code}")
    if len(out) > MAX_GIT_OUTPUT_BYTES:
        raise GitError(
            f"git output exceeded {MAX_GIT_OUTPUT_BYTES} bytes; narrow the diff range or add excludes"
        )
    return out


def find_repo_root(start: Path) -> Path:
    """Return the working-tree root of the git repository containing ``start``."""

    if not start.exists():
        raise GitError(f"path not found: {start}")
    if not start.is_dir():
        raise GitError(f"not a directory: {start}")
    code, is_bare_out, _ = _try_git(start, ["rev-parse", "--is-bare-repository"])
    if code == 0 and is_bare_out.decode("ascii", errors="replace").strip() == "true":
        raise GitError(f"bare repositories have no working tree to verify: {start}")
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


def _untracked_changes(
    root: Path,
    excludes: tuple[str, ...],
    *,
    budget: BudgetTracker | None = None,
) -> list[FileChange]:
    out = run_git(root, ["ls-files", "--others", "--exclude-standard", "-z"])
    changes: list[FileChange] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="replace").replace("\\", "/")
        if is_excluded(rel, excludes):
            continue
        target = repo_path(root, rel)
        if target is None:
            continue
        try:
            if not target.is_file():
                continue
            size = target.stat().st_size
            limit = budget.budget.max_file_bytes if budget else MAX_UNTRACKED_BYTES
            if size > limit:
                if budget:
                    budget.record_event(
                        resource="untracked_file_bytes",
                        scope=rel,
                        limit=limit,
                        actual=size,
                        detail=f"untracked file '{rel}' treated as binary/skipped ({size} > {limit} bytes)",
                    )
                changes.append(FileChange(path=rel, status="added", binary=True))
                continue
            data = safe_read_bytes(root, rel, max_bytes=limit)
            if data is None:
                continue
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


def _validate_ref_argument(value: str, *, flag: str) -> str:
    """Reject revision arguments that git could parse as options or that are malformed."""

    if not value or not value.strip():
        raise GitError(f"{flag} requires a non-empty git revision")
    if value.startswith("-") or "\0" in value or "\n" in value or "\r" in value:
        raise GitError(f"invalid revision for {flag}: {value!r}")
    return value.strip()


def collect_changes(
    root: Path,
    *,
    staged: bool = False,
    base: str | None = None,
    range_spec: str | None = None,
    excludes: tuple[str, ...] = (),
    budget: BudgetTracker | None = None,
) -> ChangeSet:
    """Collect the changes for the requested diff mode."""

    selected = sum(bool(option) for option in (staged, base, range_spec))
    if selected > 1:
        raise GitError("choose only one of --staged, --base or --range")
    if base is not None:
        base = _validate_ref_argument(base, flag="--base")
    if range_spec is not None:
        range_spec = _validate_ref_argument(range_spec, flag="--range")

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
        code, _, _ = _try_git(
            root, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}"]
        )
        if code != 0:
            raise GitError(f"cannot resolve base ref: {base}")
        if not has_head:
            raise GitError("--base requires at least one commit (HEAD is missing)")
        code, mb_out, _ = _try_git(root, ["merge-base", "--end-of-options", base, "HEAD"])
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
        files.extend(_untracked_changes(root, excludes, budget=budget))
    return ChangeSet(files=files, mode=mode, label=label)


def head_commit(root: Path) -> str | None:
    """Return the full commit hash of HEAD, or ``None`` for an unborn branch."""

    code, out, _ = _try_git(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    if code != 0:
        return None
    text = out.decode("ascii", errors="replace").strip()
    return text or None


def head_tree(root: Path) -> str | None:
    """Return the full tree hash of HEAD, or ``None`` for an unborn branch."""

    code, out, _ = _try_git(root, ["rev-parse", "--verify", "--quiet", "HEAD^{tree}"])
    if code != 0:
        return None
    text = out.decode("ascii", errors="replace").strip()
    return text or None


def git_version_string(root: Path | None = None) -> str | None:
    """Return cleaned ``git --version`` string without spawning outside safe env."""

    cwd = root if root is not None else Path.cwd()
    try:
        proc = subprocess.run(
            ["git", "--version"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=_isolated_git_env(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def list_repo_entries(root: Path) -> list[str]:
    """Return every path reported by git (tracked and untracked, not ignored)."""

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
        result.append(rel)
    return result


def list_repo_files(root: Path) -> list[str]:
    """Return existing, safely contained regular repository files (gitignore-aware)."""

    result: list[str] = []
    for rel in list_repo_entries(root):
        target = repo_path(root, rel)
        if target is not None and target.is_file():
            result.append(rel)
    return result


def list_gitlinks(root: Path) -> dict[str, str]:
    """Return ``{path: expected_commit_sha}`` for mode ``160000`` submodule entries in index."""

    code, out, _ = _try_git(root, ["ls-files", "--stage", "-z"])
    if code != 0:
        return {}
    gitlinks: dict[str, str] = {}
    for entry in out.split(b"\0"):
        if not entry:
            continue
        decoded = entry.decode("utf-8", errors="replace")
        if "\t" not in decoded:
            continue
        meta, rel = decoded.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 2 and parts[0] == "160000":
            gitlinks[rel.replace("\\", "/")] = parts[1]
    return dict(sorted(gitlinks.items()))


def inspect_submodules(
    root: Path,
    *,
    include_recursive: bool = False,
    max_depth: int = DEFAULT_BUDGET.max_submodule_depth,
    max_count: int = DEFAULT_BUDGET.max_submodule_count,
    _depth: int = 0,
    _counter: list[int] | None = None,
) -> dict[str, object]:
    """Inspect submodule gitlinks without fetching remote objects."""

    counter = _counter if _counter is not None else [0]
    gitlinks = list_gitlinks(root)
    items: list[dict[str, object]] = []
    truncated = False

    for rel, expected_commit in gitlinks.items():
        if counter[0] >= max_count:
            truncated = True
            break
        counter[0] += 1

        sub_path = repo_path(root, rel)
        actual_commit: str | None = None
        state = "unsupported"
        nested: list[dict[str, object]] = []

        if sub_path is None:
            state = "missing"
        elif not sub_path.exists():
            state = "missing"
        elif not sub_path.is_dir():
            state = "unsupported"
        else:
            git_marker = sub_path / ".git"
            if not git_marker.exists():
                state = "uninitialized"
            else:
                code_head, out_head, _ = _try_git(sub_path, ["rev-parse", "--verify", "--quiet", "HEAD"])
                if code_head != 0:
                    state = "uninitialized"
                else:
                    actual_commit = out_head.decode("ascii", errors="replace").strip() or None
                    code_st, out_st, _ = _try_git(sub_path, ["status", "--porcelain", "-z"])
                    if code_st != 0:
                        state = "unsupported"
                    elif out_st:
                        state = "dirty"
                    elif actual_commit != expected_commit:
                        state = "commit_mismatch"
                    else:
                        state = "clean"

                    if include_recursive and _depth + 1 < max_depth and state in {"clean", "dirty", "commit_mismatch"}:
                        nested_report = inspect_submodules(
                            sub_path,
                            include_recursive=True,
                            max_depth=max_depth,
                            max_count=max_count,
                            _depth=_depth + 1,
                            _counter=counter,
                        )
                        nested = list(nested_report.get("entries", []))  # type: ignore[arg-type]
                        if nested_report.get("truncated"):
                            truncated = True

        entry: dict[str, object] = {
            "path": rel,
            "expected_commit": expected_commit,
            "actual_commit": actual_commit,
            "state": state,
        }
        if include_recursive and nested:
            entry["nested"] = nested
        items.append(entry)

    return {
        "count": len(items),
        "content_included": include_recursive,
        "truncated": truncated,
        "entries": items,
    }


def inspect_git_state(root: Path, *, include_submodules: bool = False) -> dict[str, object]:
    """Collect read-only repository provenance (HEAD, tree, worktree/shallow/detached/submodules)."""

    head = head_commit(root)
    tree = head_tree(root)
    _, sym_out, _ = _try_git(root, ["symbolic-ref", "--quiet", "HEAD"])
    detached = head is not None and not sym_out.strip()
    code_sh, sh_out, _ = _try_git(root, ["rev-parse", "--is-shallow-repository"])
    shallow = code_sh == 0 and sh_out.decode("ascii", errors="replace").strip() == "true"
    code_gd, gd_out, _ = _try_git(root, ["rev-parse", "--git-dir"])
    code_cd, cd_out, _ = _try_git(root, ["rev-parse", "--git-common-dir"])
    linked_worktree = (
        code_gd == 0
        and code_cd == 0
        and gd_out.strip() != cd_out.strip()
    )
    submodules = inspect_submodules(root, include_recursive=include_submodules)
    return {
        "head": head,
        "tree": tree,
        "unborn": head is None,
        "detached_head": detached,
        "shallow_clone": shallow,
        "linked_worktree": linked_worktree,
        "submodules": submodules,
    }
