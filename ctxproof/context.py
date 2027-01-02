"""Shared, lazily-populated analysis context passed to every rule."""

from __future__ import annotations

from pathlib import Path

from .budgets import DEFAULT_BUDGET, BudgetTracker
from .cache import VerificationCache
from .config import Config
from .gitio import list_repo_files
from .model import ChangeSet, FileChange
from .paths import is_code_path, is_doc_path, is_excluded, is_historical_doc, repo_path, safe_read_bytes

MAX_TEXT_BYTES = DEFAULT_BUDGET.max_file_bytes


class Context:
    """Repository snapshot + current change set used by all rules."""

    def __init__(
        self,
        root: Path,
        changes: ChangeSet,
        config: Config,
        *,
        budget: BudgetTracker | None = None,
        cache: VerificationCache | None = None,
    ) -> None:
        self.root = root
        self.changes = changes
        self.config = config
        self.budget = budget or BudgetTracker()
        self.cache = cache
        self._repo_files: list[str] | None = None
        self._repo_file_set: frozenset[str] | None = None
        self._repo_dirs: frozenset[str] | None = None
        self._text_cache: dict[str, str | None] = {}
        self._py_analysis_cache: dict[str, dict[str, object]] = {}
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
        """Return UTF-8-ish text for ``rel`` or ``None`` for missing/binary/large/budgeted files."""

        if rel in self._text_cache:
            return self._text_cache[rel]
        target = repo_path(self.root, rel)
        text: str | None = None
        if target is not None:
            try:
                if target.is_file():
                    size = target.stat().st_size
                    effective_max = min(self.budget.budget.max_file_bytes, MAX_TEXT_BYTES)
                    if size <= effective_max and self.budget.admit_file(rel, size):
                        data = safe_read_bytes(
                            self.root, rel, max_bytes=effective_max
                        )
                        if data is not None and b"\0" not in data[:8000]:
                            text = data.decode("utf-8", errors="replace")
                    elif size > effective_max:
                        self.budget.record_event(
                            resource="file_bytes",
                            scope=rel,
                            limit=effective_max,
                            actual=size,
                            detail=f"file skipped ({size} bytes exceeds {effective_max} limit)",
                        )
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

    def python_analysis(self, rel: str, text: str) -> dict[str, object]:
        """Return AST error, mutable defaults, and security hits using memory/disk caches."""

        if rel in self._py_analysis_cache:
            return self._py_analysis_cache[rel]

        import hashlib
        from . import __version__, astpy

        file_sha = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        analyzer_ver = f"{__version__}-py-ast-1"
        if self.cache is not None:
            cached = self.cache.get(
                analyzer_name="python_ast",
                analyzer_version=analyzer_ver,
                rel_path=rel,
                file_sha256=file_sha,
            )
            if isinstance(cached, dict) and "ok" in cached:
                self._py_analysis_cache[rel] = cached
                return cached

        parsed = astpy.parse_source(
            text,
            max_lines=self.budget.budget.max_ast_lines,
            max_nodes=self.budget.budget.max_ast_nodes,
        )
        if parsed.tree is None:
            if parsed.error_kind == "limit":
                self.budget.record_event(
                    resource="python_ast",
                    scope=rel,
                    limit=self.budget.budget.max_ast_nodes,
                    actual=self.budget.budget.max_ast_nodes + 1,
                    detail=parsed.error_message or "Python AST budget exceeded",
                )
            summary: dict[str, object] = {
                "ok": False,
                "error_kind": parsed.error_kind,
                "error_message": parsed.error_message,
                "error_line": parsed.error_line,
                "mutable_defaults": [],
                "security_hits": [],
            }
        else:
            summary = {
                "ok": True,
                "error_kind": None,
                "error_message": None,
                "error_line": None,
                "mutable_defaults": [list(item) for item in astpy.mutable_default_arguments(parsed.tree)],
                "security_hits": [list(item) for item in astpy.python_security_hits(parsed.tree)],
            }
        if self.cache is not None:
            self.cache.put(
                analyzer_name="python_ast",
                analyzer_version=analyzer_ver,
                rel_path=rel,
                file_sha256=file_sha,
                value=summary,
            )
        self._py_analysis_cache[rel] = summary
        return summary
