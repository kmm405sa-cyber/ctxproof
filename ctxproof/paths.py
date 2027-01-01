"""Path classification helpers shared across rules."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path, PurePosixPath

DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".mdx", ".rst"})
CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".cs",
        ".java",
        ".kt",
        ".kts",
        ".rs",
        ".rb",
        ".php",
        ".ps1",
        ".psm1",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".swift",
        ".scala",
        ".sh",
        ".bash",
        ".zsh",
        ".lua",
        ".dart",
        ".vue",
        ".svelte",
    }
)
TEST_DIR_NAMES: frozenset[str] = frozenset({"test", "tests", "__tests__", "spec", "specs"})
_TEST_NAME_RE = re.compile(
    r"(^test_|_test\.[a-z0-9]+$|\.test\.[a-z0-9]+$|\.spec\.[a-z0-9]+$|tests?\.cs$)"
)


def posix(path: str) -> str:
    """Normalize path separators to forward slashes."""

    return path.replace("\\", "/")


def suffix(path: str) -> str:
    """Return the lowercase file extension."""

    return PurePosixPath(posix(path)).suffix.lower()


def is_doc_path(path: str) -> bool:
    """Return True if ``path`` is a documentation file."""

    return suffix(path) in DOC_EXTENSIONS


def is_code_path(path: str) -> bool:
    """Return True if ``path`` is a recognized source-code file."""

    return suffix(path) in CODE_EXTENSIONS


def is_test_path(path: str) -> bool:
    """Return True if ``path`` looks like a test file."""

    p = PurePosixPath(posix(path).lower())
    if any(part in TEST_DIR_NAMES for part in p.parts[:-1]):
        return True
    return bool(_TEST_NAME_RE.search(p.name))


def is_dunder_module(path: str) -> bool:
    """Return True for package plumbing files such as ``__init__.py``."""

    name = PurePosixPath(posix(path)).name
    return name in {"__init__.py", "__main__.py", "__init__.pyi"}


def repo_path(root: Path, rel: str) -> Path | None:
    """Return the resolved path for a repo-relative ``rel`` if it stays inside ``root``.

    Rejects NUL bytes, absolute paths, drive-qualified paths, ``..`` segments,
    the repository root itself, and symlinks (or junctions) whose real target
    escapes the repository.
    """

    if not rel or "\0" in rel:
        return None
    normalized = posix(rel)
    pure = PurePosixPath(normalized)
    if not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        return None
    if any(part in {"..", ""} for part in pure.parts):
        return None
    root_real = os.path.realpath(root)
    candidate = os.path.join(root_real, *pure.parts)
    target_real = os.path.realpath(candidate)
    try:
        if os.path.commonpath([root_real, target_real]) != root_real:
            return None
    except ValueError:
        return None
    if os.path.normcase(target_real) == os.path.normcase(root_real):
        return None
    return Path(target_real)


def is_excluded(path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    """Return True if ``path`` matches any exclude glob."""

    normalized = posix(path)
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in patterns)


_HISTORICAL_DOC_PREFIXES: tuple[str, ...] = (
    "CHANGELOG",
    "CHANGES",
    "HISTORY",
    "NEWS",
    "RELEASE",
    "MIGRATION",
    "UPGRADING",
    "BREAKING",
)


def is_historical_doc(path: str) -> bool:
    """Return True for changelog/migration style docs excluded from drift scans.

    These documents intentionally keep mentioning removed symbols, flags and
    old paths, so symbol/flag/link drift rules skip them to avoid noise.
    """

    name = PurePosixPath(posix(path)).name.upper()
    return name.startswith(_HISTORICAL_DOC_PREFIXES)
