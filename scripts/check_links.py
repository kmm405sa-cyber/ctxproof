"""Check relative Markdown links across the repository.

Exit code 0 when every relative link target exists, 1 otherwise. External URLs,
pure anchors and template expressions are ignored. This complements the DOC001
rule, which only examines Markdown files changed in the current diff.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ctxproof.mdlinks import clean_target, iter_links, resolve_relative  # noqa: E402

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    ".venv-smoke",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "node_modules",
    "__pycache__",
}


def markdown_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*.md")):
        relative = path.relative_to(root)
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in relative.parts):
            continue
        found.append(path)
    return found


def check(root: Path) -> list[str]:
    problems: list[str] = []
    for path in markdown_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{relative}: unreadable: {exc}")
            continue
        for line, raw in iter_links(text):
            target = clean_target(raw)
            if target is None:
                continue
            if any(ch in target for ch in "{}*<>"):
                # Template or glob-like placeholder (for example in documentation
                # describing link syntax); not a concrete relative target.
                continue
            resolved = resolve_relative(relative, target)
            if resolved is None:
                problems.append(f"{relative}:{line}: link escapes repository: {raw}")
                continue
            if resolved == "":
                continue
            candidate = root / resolved
            if not (candidate.exists() or candidate.is_dir()):
                problems.append(f"{relative}:{line}: missing link target: {raw}")
    return problems


def main() -> int:
    problems = check(REPO_ROOT)
    files = markdown_files(REPO_ROOT)
    if problems:
        for problem in problems:
            print(problem)
        print(f"FAILED: {len(problems)} broken link(s) in {len(files)} Markdown file(s)")
        return 1
    print(f"OK: {len(files)} Markdown files checked, no broken relative links")
    return 0


if __name__ == "__main__":
    sys.exit(main())
