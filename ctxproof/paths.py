"""Path classification, containment, special-file guards, and collision checks."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import unicodedata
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
        ".luau",
        ".sql",
        ".dart",
        ".vue",
        ".svelte",
    }
)
TEST_DIR_NAMES: frozenset[str] = frozenset({"test", "tests", "__tests__", "spec", "specs"})
_DEPENDENCY_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "package.json",
        "cargo.toml",
        "go.mod",
        "pipfile",
        "gemfile",
        "composer.json",
    }
)
_MANIFEST_REQ_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_TEST_NAME_RE = re.compile(
    r"(^test_|_test\.[a-z0-9]+$|\.test\.[a-z0-9]+$|\.spec\.[a-z0-9]+$|tests?\.cs$)"
)


def is_dependency_manifest(path: str) -> bool:
    """Return True when ``path`` looks like a package manager manifest file."""

    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    return name in _DEPENDENCY_MANIFEST_NAMES or bool(_MANIFEST_REQ_RE.match(name))
_WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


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


def has_unsafe_path_shape(rel: str) -> bool:
    """Return True for traversal, UNC/device paths, reserved names, NUL, or empty parts."""

    if not rel or "\0" in rel:
        return True
    if rel.startswith(("//", "\\\\", "\\")):
        return True
    normalized = posix(rel)
    if normalized.startswith(("/", "//")):
        return True
    pure = PurePosixPath(normalized)
    if not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        return True
    for part in pure.parts:
        if part in {".", "..", ""}:
            return True
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_DEVICES:
            return True
    return False


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True when ``path`` is a symlink or a Windows NTFS junction/reparse point."""

    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        try:
            if is_junction(path):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_contained(root_real: str, target_real: str) -> bool:
    try:
        if os.path.commonpath([root_real, target_real]) != root_real:
            return False
    except ValueError:
        return False
    if os.path.normcase(target_real) == os.path.normcase(root_real):
        return False
    return True


def repo_path(root: Path, rel: str) -> Path | None:
    """Return the resolved path for a repo-relative ``rel`` if it stays inside ``root``.

    Rejects NUL bytes, UNC/device prefixes, Windows reserved device names,
    absolute/drive-qualified paths, ``..`` segments, the repository root
    itself, and symlinks or junctions whose real target escapes ``root``.
    """

    if has_unsafe_path_shape(rel):
        return None
    normalized = posix(rel)
    pure = PurePosixPath(normalized)
    root_real = os.path.realpath(root)
    candidate = os.path.join(root_real, *pure.parts)
    # Check intermediate directories and the leaf for junctions/symlinks escaping root.
    probe = Path(root_real)
    for part in pure.parts:
        probe = probe / part
        if is_reparse_or_symlink(probe):
            try:
                resolved_link = os.path.realpath(probe)
            except OSError:
                return None
            if not _is_contained(root_real, resolved_link):
                return None
    target_real = os.path.realpath(candidate)
    if not _is_contained(root_real, target_real):
        return None
    return Path(target_real)


def safe_read_bytes(
    root: Path,
    rel: str,
    *,
    max_bytes: int = 2 * 1024 * 1024,
) -> bytes | None:
    """Safely read bytes of a regular repository file with containment and TOCTOU checks.

    Returns ``None`` if missing, escaping, non-regular (FIFO/socket/device/dir),
    oversized, or concurrently replaced while opening.
    """

    target = repo_path(root, rel)
    if target is None:
        return None
    try:
        st_before = os.stat(target, follow_symlinks=True)
    except OSError:
        return None
    if not stat.S_ISREG(st_before.st_mode):
        return None
    if st_before.st_size > max_bytes:
        return None

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    # Target has already been resolved to the canonical in-repo path via realpath;
    # O_NOFOLLOW prevents swapping the resolved final component with a link.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        flags |= nofollow
    try:
        fd = os.open(str(target), flags)
    except OSError:
        return None
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            return None
        if (st_before.st_ino and st_fd.st_ino and st_before.st_ino != st_fd.st_ino) or (
            st_fd.st_size > max_bytes
        ):
            return None
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            return None
        return data
    except OSError:
        return None
    finally:
        os.close(fd)


def detect_path_collisions(paths: list[str]) -> list[dict[str, object]]:
    """Detect case-insensitive and Unicode NFC/NFD path collisions in a file list."""

    by_folded: dict[str, set[str]] = {}
    by_unicode: dict[str, set[str]] = {}
    for raw in paths:
        norm = posix(raw)
        by_folded.setdefault(norm.casefold(), set()).add(norm)
        by_unicode.setdefault(unicodedata.normalize("NFC", norm), set()).add(norm)

    collisions: list[dict[str, object]] = []
    seen_groups: set[tuple[str, ...]] = set()
    for kind, bucket in (("case", by_folded), ("unicode", by_unicode)):
        for group in bucket.values():
            if len(group) <= 1:
                continue
            ordered = tuple(sorted(group))
            if ordered in seen_groups:
                continue
            seen_groups.add(ordered)
            collisions.append({"kind": kind, "paths": list(ordered)})
    collisions.sort(key=lambda item: tuple(item["paths"]))  # type: ignore[arg-type]
    return collisions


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
