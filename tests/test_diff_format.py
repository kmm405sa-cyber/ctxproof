"""Tests for diff-scoped formatting and external formatter security boundaries."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof import execsec
from ctxproof.config import Config
from ctxproof.diff_format import (
    ALLOWLISTED_FORMATTERS,
    DiffFormatResult,
    FormatIssue,
    render_diff_format,
    run_diff_format,
)
from ctxproof.execsec import ExecutionPolicy, ExecutionResult, ExecutionSecurityError
from ctxproof.gitio import collect_changes
from ctxproof.model import ChangeSet, FileChange, Line
from tests.helpers import GitRepo


class DiffFormatDataModelTests(unittest.TestCase):
    def test_allowlisted_formatters_and_dataclasses_to_dict(self) -> None:
        self.assertEqual(
            ALLOWLISTED_FORMATTERS,
            ("builtin", "ruff", "black", "prettier", "gofmt", "rustfmt"),
        )
        issue = FormatIssue(
            file="src/app.py",
            line=12,
            rule="trailing_whitespace",
            detail="trailing whitespace on changed line",
        )
        self.assertEqual(
            issue.to_dict(),
            {
                "file": "src/app.py",
                "line": 12,
                "rule": "trailing_whitespace",
                "detail": "trailing whitespace on changed line",
            },
        )
        result = DiffFormatResult(
            tool="builtin",
            applied=False,
            clean=False,
            files_checked=("src/app.py",),
            files_modified=(),
            issues=(issue,),
            patch="--- a/src/app.py\n+++ b/src/app.py\n",
            notes=("note 1",),
        )
        self.assertEqual(
            result.to_dict(),
            {
                "tool": "builtin",
                "applied": False,
                "clean": False,
                "files_checked": ["src/app.py"],
                "files_modified": [],
                "issues": [issue.to_dict()],
                "patch": "--- a/src/app.py\n+++ b/src/app.py\n",
                "notes": ["note 1"],
            },
        )


class BuiltinDiffFormatTests(unittest.TestCase):
    def test_read_only_default_never_modifies_disk(self) -> None:
        raw = "def greet():\n    return 'hi'   \n"
        with GitRepo({"src/app.py": "def greet():\n    return 'old'\n"}) as repo:
            repo.write("src/app.py", raw)
            changes = collect_changes(repo.root)
            res = run_diff_format(repo.root, changes)

            self.assertFalse(res.applied)
            self.assertFalse(res.clean)
            self.assertEqual(res.files_checked, ("src/app.py",))
            self.assertEqual(res.files_modified, ())
            self.assertEqual(len(res.issues), 1)
            self.assertEqual(res.issues[0].file, "src/app.py")
            self.assertEqual(res.issues[0].line, 2)
            self.assertEqual(res.issues[0].rule, "trailing_whitespace")
            self.assertIn("-    return 'hi'   \n+    return 'hi'\n", res.patch)
            self.assertEqual((repo.root / "src/app.py").read_text(encoding="utf-8"), raw)

    def test_strictly_scoped_to_added_lines_leaves_legacy_untouched(self) -> None:
        initial = (
            "# legacy trailing spaces   \n"
            "\tlegacy_tab_line = 1\n"
            "def f():\n"
            "    return 1\n"
        )
        updated = (
            "# legacy trailing spaces   \n"
            "\tlegacy_tab_line = 1\n"
            "def f():\n"
            "    return 2   \n"
        )
        with GitRepo({"src/legacy.py": initial}) as repo:
            repo.write("src/legacy.py", updated)
            changes = collect_changes(repo.root)

            check_res = run_diff_format(repo.root, changes, apply=False)
            self.assertFalse(check_res.clean)
            self.assertEqual([i.line for i in check_res.issues], [4])
            self.assertEqual(check_res.issues[0].rule, "trailing_whitespace")

            apply_res = run_diff_format(repo.root, changes, apply=True)
            self.assertTrue(apply_res.applied)
            self.assertTrue(apply_res.clean)
            self.assertEqual(apply_res.files_modified, ("src/legacy.py",))
            self.assertEqual(apply_res.issues, ())

            on_disk = (repo.root / "src/legacy.py").read_text(encoding="utf-8")
            self.assertEqual(
                on_disk,
                (
                    "# legacy trailing spaces   \n"
                    "\tlegacy_tab_line = 1\n"
                    "def f():\n"
                    "    return 2\n"
                ),
            )
            recheck = run_diff_format(repo.root, collect_changes(repo.root), apply=False)
            self.assertTrue(recheck.clean)

    def test_preserves_crlf_and_fixes_missing_final_newline(self) -> None:
        with GitRepo(readme=False, commit=False) as repo:
            repo.git("config", "core.autocrlf", "false")
            (repo.root / "src").mkdir(parents=True, exist_ok=True)
            (repo.root / "src/win.py").write_bytes(b"a = 1\r\n")
            repo.commit(message="crlf base")
            (repo.root / "src/win.py").write_bytes(b"a = 1\r\nb = 2   ")
            changes = collect_changes(repo.root)

            check_res = run_diff_format(repo.root, changes)
            self.assertFalse(check_res.clean)
            self.assertEqual(
                [(i.line, i.rule) for i in check_res.issues],
                [(2, "missing_final_newline"), (2, "trailing_whitespace")],
            )
            self.assertIn("\\ No newline at end of file", check_res.patch)

            apply_res = run_diff_format(repo.root, changes, apply=True)
            self.assertTrue(apply_res.applied)
            self.assertTrue(apply_res.clean)
            self.assertEqual(apply_res.files_modified, ("src/win.py",))
            self.assertEqual((repo.root / "src/win.py").read_bytes(), b"a = 1\r\nb = 2\r\n")

    def test_eof_newline_added_without_touching_untouched_last_line_whitespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "mod.py"
            target.write_bytes(b"a = 1   \nb = 2   ")
            changes = ChangeSet(
                files=[FileChange(path="mod.py", status="modified", added=[Line(1, "a = 1   ")])],
                mode="worktree",
                label="test",
            )
            res = run_diff_format(root, changes, apply=True)
            self.assertTrue(res.clean)
            self.assertEqual(res.files_modified, ("mod.py",))
            self.assertEqual(target.read_bytes(), b"a = 1\nb = 2   \n")

    def test_markdown_preserves_two_space_hard_breaks_and_strips_other_ws(self) -> None:
        content = (
            "# Title\n"
            "Keep break  \n"
            "Too many   \n"
            "  \n"
            "Tab end\t\n"
        )
        with GitRepo({"docs/guide.md": "# Title\n"}) as repo:
            repo.write("docs/guide.md", content)
            changes = collect_changes(repo.root)

            check_res = run_diff_format(repo.root, changes)
            self.assertFalse(check_res.clean)
            self.assertEqual([i.line for i in check_res.issues], [3, 4, 5])

            apply_res = run_diff_format(repo.root, changes, apply=True)
            self.assertTrue(apply_res.clean)
            self.assertEqual(
                (repo.root / "docs/guide.md").read_text(encoding="utf-8"),
                "# Title\nKeep break  \nToo many\n\nTab end\n",
            )

    def test_mixed_tabs_indent_and_tab_native_protections(self) -> None:
        with GitRepo(
            {
                "src/app.py": "def run():\n    x = 1\n",
                "Makefile": "all:\n\techo ok\n",
                "data/items.tsv": "col1\tcol2\n",
                "cmd/main.go": "package main\n\nfunc main() {\n}\n",
            }
        ) as repo:
            repo.write("src/app.py", "def run():\n    x = 1\n  \ty = 2\n\tz = 3\n")
            repo.write("Makefile", "all:\n\techo ok\n\techo done\n")
            repo.write("data/items.tsv", "col1\tcol2\n\tval\t\n")
            repo.write("cmd/main.go", "package main\n\nfunc main() {\n\tprintln(1)\n}\n")

            changes = collect_changes(repo.root)
            check_res = run_diff_format(repo.root, changes)
            self.assertFalse(check_res.clean)
            self.assertEqual(
                [(i.file, i.line, i.rule) for i in check_res.issues],
                [
                    ("src/app.py", 3, "mixed_tabs_indent"),
                    ("src/app.py", 4, "mixed_tabs_indent"),
                ],
            )

            apply_res = run_diff_format(repo.root, changes, apply=True)
            self.assertTrue(apply_res.clean)
            self.assertEqual(apply_res.files_modified, ("src/app.py",))
            self.assertEqual(
                (repo.root / "src/app.py").read_text(encoding="utf-8"),
                "def run():\n    x = 1\n    y = 2\n    z = 3\n",
            )
            # Tab-native files remain completely intact.
            self.assertEqual(
                (repo.root / "Makefile").read_text(encoding="utf-8"),
                "all:\n\techo ok\n\techo done\n",
            )
            self.assertEqual(
                (repo.root / "data/items.tsv").read_text(encoding="utf-8"),
                "col1\tcol2\n\tval\t\n",
            )
            self.assertEqual(
                (repo.root / "cmd/main.go").read_text(encoding="utf-8"),
                "package main\n\nfunc main() {\n\tprintln(1)\n}\n",
            )

    def test_pure_tab_indented_js_file_not_corrupted(self) -> None:
        with GitRepo({"web/tabbed.js": "function f() {\n\treturn 1;\n}\n"}) as repo:
            repo.write("web/tabbed.js", "function f() {\n\treturn 1;\n\tconst x = 2;\n}\n")
            res = run_diff_format(repo.root, collect_changes(repo.root), apply=True)
            self.assertTrue(res.clean)
            self.assertEqual(res.files_modified, ())

    def test_skips_empty_file_deleted_binary_excluded_and_escaping_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.py"
            outside.write_text("bad = 1   \n", encoding="utf-8")
            root = base / "repo"
            root.mkdir()
            (root / "empty.py").write_bytes(b"")
            (root / "bin.dat").write_bytes(b"\x00\x01bad   ")
            (root / "ignored.py").write_text("x = 1   \n", encoding="utf-8")
            (root / "ok.py").write_text("ok = 1   \n", encoding="utf-8")

            link_path = root / "escape.py"
            has_symlink = True
            try:
                os.symlink(outside, link_path)
            except (OSError, NotImplementedError):
                has_symlink = False

            changes_list = [
                FileChange(path="gone.py", status="deleted", removed=[Line(1, "x")]),
                FileChange(path="bin_flag.png", status="added", binary=True),
                FileChange(path="bin.dat", status="added", added=[Line(1, "bad   ")]),
                FileChange(path="empty.py", status="added", added=[]),
                FileChange(path="ignored.py", status="added", added=[Line(1, "x = 1   ")]),
                FileChange(path="../outside.py", status="modified", added=[Line(1, "bad = 1   ")]),
                FileChange(path="ok.py", status="added", added=[Line(1, "ok = 1   ")]),
            ]
            if has_symlink:
                changes_list.append(
                    FileChange(path="escape.py", status="added", added=[Line(1, "bad = 1   ")])
                )

            changes = ChangeSet(files=changes_list, mode="worktree", label="test")
            res = run_diff_format(
                root,
                changes,
                config=Config(exclude=("ignored.py",)),
                apply=True,
            )
            self.assertEqual(res.files_checked, ("ok.py",))
            self.assertEqual(res.files_modified, ("ok.py",))
            self.assertTrue(res.clean)
            self.assertEqual(outside.read_text(encoding="utf-8"), "bad = 1   \n")
            self.assertEqual((root / "ignored.py").read_text(encoding="utf-8"), "x = 1   \n")
            self.assertEqual((root / "ok.py").read_text(encoding="utf-8"), "ok = 1\n")


class ExternalFormatterSecurityTests(unittest.TestCase):
    def _sample_repo(self) -> tuple[GitRepo, ChangeSet]:
        repo = GitRepo({"src/app.py": "x=1\n"})
        repo.write("src/app.py", "x=1+2\n")
        return repo, collect_changes(repo.root)

    def test_unknown_tool_raises_value_error(self) -> None:
        repo, changes = self._sample_repo()
        self.addCleanup(repo.cleanup)
        for bad_tool in ("autopep8", "sh", "", "ruff;rm -rf /"):
            with self.subTest(bad_tool=bad_tool):
                with self.assertRaises(ValueError):
                    run_diff_format(repo.root, changes, tool=bad_tool)

    def test_external_tool_denied_without_explicit_authorization(self) -> None:
        repo, changes = self._sample_repo()
        self.addCleanup(repo.cleanup)
        with mock.patch.object(execsec, "execute_command") as exec_mock:
            # Missing allow_tools
            with self.assertRaises(ExecutionSecurityError):
                run_diff_format(
                    repo.root,
                    changes,
                    tool="ruff",
                    allow_tools=False,
                    execution_policy=ExecutionPolicy(allow_execution=True),
                )
            # Missing execution_policy
            with self.assertRaises(ExecutionSecurityError):
                run_diff_format(
                    repo.root,
                    changes,
                    tool="ruff",
                    allow_tools=True,
                    execution_policy=None,
                )
            # Disabled execution_policy
            with self.assertRaises(ExecutionSecurityError):
                run_diff_format(
                    repo.root,
                    changes,
                    tool="ruff",
                    allow_tools=True,
                    execution_policy=ExecutionPolicy(allow_execution=False),
                )
            exec_mock.assert_not_called()

    def test_missing_executable_raises_security_error(self) -> None:
        repo, changes = self._sample_repo()
        self.addCleanup(repo.cleanup)
        with mock.patch("ctxproof.diff_format.shutil.which", return_value=None):
            with self.assertRaises(ExecutionSecurityError):
                run_diff_format(
                    repo.root,
                    changes,
                    tool="ruff",
                    allow_tools=True,
                    execution_policy=ExecutionPolicy(allow_execution=True),
                )

    def test_authorized_ruff_check_and_apply_with_mocked_execsec(self) -> None:
        repo, changes = self._sample_repo()
        self.addCleanup(repo.cleanup)
        policy = ExecutionPolicy(allow_execution=True)

        check_exec_res = ExecutionResult(
            executed=True,
            command=("/usr/bin/ruff", "format", "--check", "--diff", "src/app.py"),
            exit_code=1,
            timed_out=False,
            duration_ms=12.0,
            stdout="--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x=1+2\n+x = 1 + 2\n",
            stderr="",
            output_sha256="0" * 64,
            stdout_bytes=64,
            stderr_bytes=0,
            truncated=False,
            backend="restricted-direct",
            isolated=False,
            isolation_level="restricted-direct",
            network_restricted=False,
        )

        with (
            mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/ruff"),
            mock.patch.object(execsec, "execute_command", return_value=check_exec_res) as exec_mock,
        ):
            res = run_diff_format(
                repo.root,
                changes,
                tool="ruff",
                apply=False,
                allow_tools=True,
                execution_policy=policy,
            )
            exec_mock.assert_called_once_with(
                ["/usr/bin/ruff", "format", "--check", "--diff", "src/app.py"],
                repo.root,
                policy,
            )
            self.assertFalse(res.applied)
            self.assertFalse(res.clean)
            self.assertEqual(res.files_checked, ("src/app.py",))
            self.assertEqual(res.files_modified, ())
            self.assertEqual(len(res.issues), 1)
            self.assertEqual(res.issues[0].rule, "external_formatter")
            self.assertEqual(res.issues[0].line, 1)
            self.assertIn("+x = 1 + 2", res.patch)

        def fake_apply(cmd, root, pol):
            (root / "src/app.py").write_text("x = 1 + 2\n", encoding="utf-8", newline="\n")
            return ExecutionResult(
                executed=True,
                command=tuple(cmd),
                exit_code=0,
                timed_out=False,
                duration_ms=15.0,
                stdout="1 file reformatted\n",
                stderr="",
                output_sha256="0" * 64,
                stdout_bytes=19,
                stderr_bytes=0,
                truncated=False,
                backend="restricted-direct",
                isolated=False,
                isolation_level="restricted-direct",
                network_restricted=False,
            )

        with (
            mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/ruff"),
            mock.patch.object(execsec, "execute_command", side_effect=fake_apply) as apply_mock,
        ):
            res_apply = run_diff_format(
                repo.root,
                changes,
                tool="ruff",
                apply=True,
                allow_tools=True,
                execution_policy=policy,
            )
            apply_mock.assert_called_once_with(
                ["/usr/bin/ruff", "format", "src/app.py"],
                repo.root,
                policy,
            )
            self.assertTrue(res_apply.applied)
            self.assertTrue(res_apply.clean)
            self.assertEqual(res_apply.files_modified, ("src/app.py",))
            self.assertIn("+x = 1 + 2", res_apply.patch)

    def test_gofmt_exit_zero_with_stdout_diff_and_dash_filename_guard(self) -> None:
        with GitRepo({"-weird.go": "package main\n"}) as repo:
            repo.write("-weird.go", "package main\nfunc   f() {}\n")
            changes = collect_changes(repo.root)
            policy = ExecutionPolicy(allow_execution=True)

            gofmt_res = ExecutionResult(
                executed=True,
                command=("/usr/bin/gofmt", "-d", "./-weird.go"),
                exit_code=0,
                timed_out=False,
                duration_ms=8.0,
                stdout="--- a/-weird.go\n+++ b/-weird.go\n@@ -2 +2 @@\n-func   f() {}\n+func f() {}\n",
                stderr="",
                output_sha256="0" * 64,
                stdout_bytes=70,
                stderr_bytes=0,
                truncated=False,
                backend="restricted-direct",
                isolated=False,
                isolation_level="restricted-direct",
                network_restricted=False,
            )
            with (
                mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/gofmt"),
                mock.patch.object(execsec, "execute_command", return_value=gofmt_res) as exec_mock,
            ):
                res = run_diff_format(
                    repo.root,
                    changes,
                    tool="gofmt",
                    allow_tools=True,
                    execution_policy=policy,
                )
                exec_mock.assert_called_once_with(
                    ["/usr/bin/gofmt", "-d", "./-weird.go"],
                    repo.root,
                    policy,
                )
                self.assertFalse(res.clean)
                self.assertEqual(res.issues[0].file, "-weird.go")
                self.assertEqual(res.issues[0].line, 2)

    def test_external_formatter_skips_when_no_matching_extensions_changed(self) -> None:
        repo, changes = self._sample_repo()
        self.addCleanup(repo.cleanup)
        with mock.patch("ctxproof.diff_format.shutil.which", return_value=None):
            res = run_diff_format(
                repo.root,
                changes,
                tool="gofmt",
                allow_tools=True,
                execution_policy=ExecutionPolicy(allow_execution=True),
            )
        self.assertTrue(res.clean)
        self.assertEqual(res.files_checked, ())
        self.assertIn("no eligible changed files", res.notes[0])

    def test_black_prettier_and_rustfmt_dispatch_and_error_handling(self) -> None:
        with GitRepo(
            {
                "src/app.py": "x=1\n",
                "web/app.ts": "const x=1\n",
                "src/lib.rs": "fn f(){}\n",
            }
        ) as repo:
            repo.write("src/app.py", "x=2\n")
            repo.write("web/app.ts", "const x=2\n")
            repo.write("src/lib.rs", "fn f(){let y=1;}\n")
            changes = collect_changes(repo.root)
            policy = ExecutionPolicy(allow_execution=True)

            prettier_res = ExecutionResult(
                executed=True,
                command=("/usr/bin/prettier", "--check", "web/app.ts"),
                exit_code=1,
                timed_out=False,
                duration_ms=10.0,
                stdout="[warn] web/app.ts\n",
                stderr="",
                output_sha256="0" * 64,
                stdout_bytes=18,
                stderr_bytes=0,
                truncated=False,
                backend="restricted-direct",
                isolated=False,
                isolation_level="restricted-direct",
                network_restricted=False,
            )
            with (
                mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/prettier"),
                mock.patch.object(execsec, "execute_command", return_value=prettier_res),
            ):
                p_out = run_diff_format(
                    repo.root,
                    changes,
                    tool="prettier",
                    allow_tools=True,
                    execution_policy=policy,
                )
            self.assertFalse(p_out.clean)
            self.assertEqual(p_out.files_checked, ("web/app.ts",))
            self.assertEqual(p_out.issues[0].file, "web/app.ts")

            rust_res = ExecutionResult(
                executed=True,
                command=("/usr/bin/rustfmt", "--check", "src/lib.rs"),
                exit_code=1,
                timed_out=False,
                duration_ms=9.0,
                stdout=f"Diff in {repo.root / 'src/lib.rs'} at line 1:\n-fn f(){{let y=1;}}\n+fn f() {{\n",
                stderr="",
                output_sha256="0" * 64,
                stdout_bytes=70,
                stderr_bytes=0,
                truncated=False,
                backend="restricted-direct",
                isolated=False,
                isolation_level="restricted-direct",
                network_restricted=False,
            )
            with (
                mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/rustfmt"),
                mock.patch.object(execsec, "execute_command", return_value=rust_res),
            ):
                r_out = run_diff_format(
                    repo.root,
                    changes,
                    tool="rustfmt",
                    allow_tools=True,
                    execution_policy=policy,
                )
            self.assertFalse(r_out.clean)
            self.assertEqual(r_out.issues[0].file, "src/lib.rs")
            self.assertEqual(r_out.issues[0].line, 1)

            black_err = ExecutionResult(
                executed=True,
                command=("/usr/bin/black", "--check", "--diff", "src/app.py"),
                exit_code=123,
                timed_out=False,
                duration_ms=5.0,
                stdout="",
                stderr="error: cannot format src/app.py: Cannot parse\n",
                output_sha256="0" * 64,
                stdout_bytes=45,
                stderr_bytes=45,
                truncated=False,
                backend="restricted-direct",
                isolated=False,
                isolation_level="restricted-direct",
                network_restricted=False,
            )
            with (
                mock.patch("ctxproof.diff_format.shutil.which", return_value="/usr/bin/black"),
                mock.patch.object(execsec, "execute_command", return_value=black_err),
            ):
                b_out = run_diff_format(
                    repo.root,
                    changes,
                    tool="black",
                    allow_tools=True,
                    execution_policy=policy,
                )
            self.assertFalse(b_out.clean)
            self.assertEqual(b_out.issues[0].rule, "external_formatter")
            self.assertIn("Cannot parse", b_out.issues[0].detail)


class RenderDiffFormatTests(unittest.TestCase):
    def test_render_all_formats_and_sanitization(self) -> None:
        issue = FormatIssue(
            file="src/app.py\x1b[31m",
            line=3,
            rule="trailing_whitespace",
            detail="trailing|ws\x1b[0m",
        )
        res = DiffFormatResult(
            tool="builtin",
            applied=False,
            clean=False,
            files_checked=("src/app.py",),
            files_modified=(),
            issues=(issue,),
            patch="--- a/src/app.py\n+++ b/src/app.py\n@@ -3 +3 @@\n-x = 1 \n+x = 1\n",
            notes=("checked 1 file",),
        )

        text_out = render_diff_format(res, "text")
        self.assertIn("diff-format (builtin)", text_out)
        self.assertIn("ISSUES (1)", text_out)
        self.assertNotIn("\x1b[31m", text_out)

        diff_out = render_diff_format(res, "diff")
        self.assertEqual(diff_out, res.patch)

        json_out = render_diff_format(res, "json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["tool"], "builtin")
        self.assertFalse(parsed["clean"])
        self.assertEqual(len(parsed["issues"]), 1)

        md_out = render_diff_format(res, "markdown")
        self.assertIn("# ctxproof diff-format", md_out)
        self.assertIn("trailing\\|ws", md_out)
        self.assertIn("```diff", md_out)
        self.assertNotIn("\x1b[", md_out)

        with self.assertRaises(ValueError):
            render_diff_format(res, "html")


if __name__ == "__main__":
    unittest.main()
