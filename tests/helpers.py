"""Shared helpers for tests: temporary git repositories and CLI invocation."""

from __future__ import annotations

import contextlib
import io
import subprocess
import tempfile
from pathlib import Path

from ctxproof import cli
from ctxproof.config import Config
from ctxproof.model import Report
from ctxproof.scanner import scan

DEFAULT_README = "# Test Repository\n\nSee the [guide](docs/guide.md).\n"
DEFAULT_GUIDE = "# Guide\n\nHello.\n"


class GitRepo:
    """A disposable git repository for end-to-end tests."""

    def __init__(
        self,
        files: dict[str, str] | None = None,
        *,
        readme: bool = True,
        commit: bool = True,
    ) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-test-")
        self.root = Path(self._tmp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test Author")
        self.git("config", "user.email", "author@example.com")
        initial: dict[str, str] = {}
        if readme:
            initial["README.md"] = DEFAULT_README
            initial["docs/guide.md"] = DEFAULT_GUIDE
        if files:
            initial.update(files)
        if initial and commit:
            self.commit(initial, "initial commit")
        elif initial:
            for rel, content in initial.items():
                self.write(rel, content)

    def git(self, *args: str, check: bool = True) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if check and proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")

    def write_bytes(self, rel: str, data: bytes) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def remove(self, rel: str) -> None:
        (self.root / rel).unlink()

    def stage(self) -> None:
        self.git("add", "-A")

    def commit(self, files: dict[str, str] | None = None, message: str = "change") -> str:
        if files:
            for rel, content in files.items():
                self.write(rel, content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, "--allow-empty")
        return self.git("rev-parse", "HEAD").strip()

    def scan(self, **kwargs) -> Report:
        config = kwargs.pop("config", None) or Config()
        return scan(self.root, config, **kwargs)

    def cleanup(self) -> None:
        self._tmp.cleanup()

    def __enter__(self) -> "GitRepo":
        return self

    def __exit__(self, *exc_info) -> None:
        self.cleanup()


def invoke(argv: list[str]) -> tuple[int, str, str]:
    """Call the CLI in-process and capture exit code, stdout and stderr."""

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def by_rule(report: Report, rule_id: str) -> list:
    return [finding for finding in report.findings if finding.rule == rule_id]


def rule_ids(report: Report) -> list[str]:
    return [finding.rule for finding in report.findings]
