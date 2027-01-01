"""Shared, lazily-populated analysis context passed to every rule."""

from __future__ import annotations

from pathlib import Path

from .config import Config
from .gitio import list_repo_files
from .model import ChangeSet, FileChange
from .paths import is_code_path, is_doc_path, is_excluded, is_historical_doc, repo_path

MAX_TEXT_BYTES = 2 * 1024 * 1024


class Context:
    """Repository snapshot + current change set used by all rules."""

    def __init__(self, root: Path, changes: ChangeSet, config: Config) -> None:
        self.root = root
        self.changes = changes
        self.config = config
        self._repo_files: list[str] | None = None
        self._repo_file_set: frozenset[str] | None = None
        self._repo_dirs: frozenset[str] | None = None
        self._text_cache: dict[str, str | None] = {}
        self._doc_files: list[str] | None = None
        self._code_files: list[str] | None = None

    # ---- change set helpers -------------------------------------------------

    @property
    def changed_files(self) -> list[FileChange]:
        return self.changes.files

    def changed_paths(self) -> set[str]:
        return self.changes.paths()

    def is_changed(self, path: str) -> bool:
        return path in self.changed_paths()

    # ---- repository snapshot -----------------------------------------------

    def repo_files(self) -> list[str]:
        if self._repo_files is None:
            self._repo_files = list_repo_files(self.root)
        return self._repo_files

    def repo_file_set(self) -> frozenset[str]:
        if self._repo_file_set is None:
            self._repo_file_set = frozenset(self.repo_files())
        return self._repo_file_set

    def repo_dirs(self) -> frozenset[str]:
        if self._repo_dirs is None:
            dirs: set[str] = {""}
            for path in self.repo_files():
                parts = path.split("/")
                for index in range(1, len(parts)):
                    dirs.add("/".join(parts[:index]))
            self._repo_dirs = frozenset(dirs)
        return self._repo_dirs

    def path_exists(self, normalized: str) -> bool:
        """Case-exact existence check for a repo-relative POSIX path."""

        if normalized in self.repo_file_set():
            return True
        return normalized.rstrip("/") in self.repo_dirs()

    def doc_files(self) -> list[str]:
        """Markdown/RST files eligible for documentation drift scans."""

        if self._doc_files is None:
            self._doc_files = [
                path
                for path in self.repo_files()
                if is_doc_path(path)
                and not is_historical_doc(path)
                and not is_excluded(path, self.config.exclude)
            ]
        return self._doc_files

    def code_files(self) -> list[str]:
        """Source files eligible for code scans (excluding configured globs)."""

        if self._code_files is None:
            self._code_files = [
                path
                for path in self.repo_files()
                if is_code_path(path) and not is_excluded(path, self.config.exclude)
            ]
        return self._code_files

    # ---- file content -------------------------------------------------------

    def read_text(self, rel: str) -> str | None:
        """Return UTF-8-ish text for ``rel`` or ``None`` for missing/binary/large files."""

        if rel in self._text_cache:
            return self._text_cache[rel]
        target = repo_path(self.root, rel)
        text: str | None = None
        try:
            if target is not None and target.is_file() and target.stat().st_size <= MAX_TEXT_BYTES:
                data = target.read_bytes()
                if b"\0" not in data[:8000]:
                    text = data.decode("utf-8", errors="replace")
        except OSError:
            text = None
        self._text_cache[rel] = text
        return text

    def read_lines(self, rel: str) -> list[tuple[int, str]]:
        """Return ``(line_number, line_text)`` pairs for a repository file."""

        text = self.read_text(rel)
        if text is None:
            return []
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        return [
            (number, line[:-1] if line.endswith("\r") else line)
            for number, line in enumerate(lines, start=1)
        ]
