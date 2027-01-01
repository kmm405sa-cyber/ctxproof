"""Tests for git subprocess hardening: environment, limits, timeouts and state helpers."""

from __future__ import annotations

import os
import subprocess
import unittest
from unittest import mock

from ctxproof import gitio
from ctxproof.gitio import (
    GitError,
    collect_changes,
    git_env,
    head_commit,
    list_repo_entries,
    list_repo_files,
    run_git,
)
from tests.helpers import GitRepo


class GitEnvTests(unittest.TestCase):
    def test_git_env_strips_redirect_and_helper_variables(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "HOME": "/home/dev",
            "GIT_DIR": "/tmp/other/.git",
            "GIT_WORK_TREE": "/tmp/other",
            "GIT_INDEX_FILE": "/tmp/index",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_PARAMETERS": "'core.pager=evil'",
            "GIT_EXTERNAL_DIFF": "evil-diff",
            "GIT_ASKPASS": "evil-askpass",
            "GIT_SSH_COMMAND": "evil-ssh",
            "GIT_PAGER": "less",
            "CUSTOM": "kept",
        }
        env = git_env(base)
        for name in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_EXTERNAL_DIFF",
            "GIT_ASKPASS",
            "GIT_SSH_COMMAND",
        ):
            self.assertNotIn(name, env)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_PAGER"], "cat")
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["CUSTOM"], "kept")
        # The caller's mapping is not mutated.
        self.assertEqual(base["GIT_DIR"], "/tmp/other/.git")


class GitProcessHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = GitRepo({"src/app.py": "x = 1\n"})
        self.addCleanup(self._tmp.cleanup)
        self.repo = self._tmp

    def test_redirecting_git_environment_is_ignored(self) -> None:
        with GitRepo({"other/file.py": "y = 2\n"}) as other:
            self.repo.write("src/new.py", "z = 3\n")
            env = {
                "GIT_DIR": str(other.root / ".git"),
                "GIT_WORK_TREE": str(other.root),
                "GIT_INDEX_FILE": str(other.root / ".git" / "index"),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                changes = collect_changes(self.repo.root)
            self.assertEqual(changes.paths(), {"src/new.py"})

    def test_run_git_rejects_oversized_output(self) -> None:
        with mock.patch.object(gitio, "MAX_GIT_OUTPUT_BYTES", 8):
            with self.assertRaises(GitError) as ctx:
                run_git(self.repo.root, ["ls-files"])
        self.assertIn("exceeded 8 bytes", str(ctx.exception))

    def test_timeout_is_reported_as_git_error(self) -> None:
        class FakeProc:
            killed = False

            def communicate(self, input=None, timeout=None):  # noqa: A002
                if not self.killed:
                    raise subprocess.TimeoutExpired("git", timeout)
                return (b"", b"")

            def kill(self) -> None:
                self.killed = True

        with mock.patch.object(gitio.subprocess, "Popen", return_value=FakeProc()):
            with self.assertRaises(GitError) as ctx:
                gitio._try_git(self.repo.root, ["status"])
        self.assertIn("timed out", str(ctx.exception))

    def test_missing_git_is_reported_as_git_error(self) -> None:
        with mock.patch.object(gitio.subprocess, "Popen", side_effect=FileNotFoundError()):
            with self.assertRaises(GitError) as ctx:
                gitio._try_git(self.repo.root, ["status"])
        self.assertIn("git executable not found", str(ctx.exception))

    def test_state_helpers(self) -> None:
        head = self.repo.git("rev-parse", "HEAD").strip()
        self.assertEqual(head_commit(self.repo.root), head)
        entries = list_repo_entries(self.repo.root)
        self.assertIn("src/app.py", entries)
        self.assertEqual(sorted(list_repo_files(self.repo.root)), sorted(entries))
        self.repo.write("src/untracked.py", "new = 1\n")
        self.assertIn("src/untracked.py", list_repo_entries(self.repo.root))
        self.assertIn("src/untracked.py", list_repo_files(self.repo.root))

    def test_unborn_repository_has_no_head(self) -> None:
        with GitRepo(commit=False) as repo:
            self.assertIsNone(head_commit(repo.root))

    def test_ref_arguments_cannot_inject_git_options(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "x = 1\n")
            for kwargs in (
                {"base": "--help"},
                {"base": "-p"},
                {"range_spec": "--stat"},
                {"range_spec": "--output=C:/temp/escape.diff"},
                {"base": "main\n--stat"},
                {"range_spec": "HEAD\x00--stat"},
                {"base": "   "},
            ):
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(GitError):
                        collect_changes(repo.root, **kwargs)


if __name__ == "__main__":
    unittest.main()
