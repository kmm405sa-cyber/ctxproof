"""Tests for the scan orchestrator: configuration, profiles, analysis and exclusions."""

from __future__ import annotations

import unittest

from ctxproof.config import Config, Suppression
from ctxproof.gitio import GitError
from ctxproof.profiles import ProfileError
from ctxproof.rules import registered_rule_ids
from ctxproof.scanner import scan
from tests.helpers import GitRepo


class ScannerTests(unittest.TestCase):
    def test_report_fields_and_analysis(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            report = scan(repo.root)
            self.assertEqual(report.repository, repo.root.name)
            self.assertEqual(report.mode, "worktree")
            self.assertEqual(report.label, "working tree vs HEAD")
            self.assertEqual(report.profile, "default")
            self.assertEqual(report.fail_on, "error")
            self.assertEqual(report.suppressed, [])
            analysis = report.analysis
            self.assertEqual(list(analysis["rules_enabled"]), list(registered_rule_ids()))
            languages = {entry["language"]: entry for entry in analysis["languages"]}
            self.assertEqual(languages["Python"]["files"], 1)
            self.assertEqual(languages["Python"]["level"], "ast")
            self.assertEqual(analysis["unregistered_files"], 0)
            self.assertEqual(analysis["expired_suppressions"], 0)
            self.assertIn("TST001", {finding.rule for finding in report.findings})
            self.assertIn("DOC003", {finding.rule for finding in report.findings})

    def test_ignore_and_profile_filter_rules_and_analysis(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            report = scan(repo.root, Config(ignore=("DOC003",)))
            self.assertNotIn("DOC003", {finding.rule for finding in report.findings})
            self.assertIn("TST001", {finding.rule for finding in report.findings})
            self.assertNotIn("DOC003", report.analysis["rules_enabled"])
            self.assertIn("TST001", report.analysis["rules_enabled"])

            security = scan(repo.root, Config(profile="security"))
            self.assertEqual(security.findings, [])
            self.assertEqual(security.profile, "security")
            self.assertNotIn("TST001", security.analysis["rules_enabled"])
            self.assertNotIn("DOC003", security.analysis["rules_enabled"])
            self.assertIn("SP001", security.analysis["rules_enabled"])

    def test_fail_on_resolution_precedence(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            # Warning-only findings (TST001 + DOC003 info).
            self.assertFalse(scan(repo.root).failed)
            self.assertEqual(scan(repo.root).fail_on, "error")
            self.assertTrue(scan(repo.root, fail_on="warning").failed)
            self.assertEqual(scan(repo.root, fail_on="warning").fail_on, "warning")
            self.assertFalse(scan(repo.root, Config(fail_on="never")).failed)
            self.assertEqual(scan(repo.root, Config(fail_on="never")).fail_on, "never")
            # Profile default (strict -> warning) applies when nothing else is set.
            strict = scan(repo.root, Config(profile="strict"))
            self.assertEqual(strict.fail_on, "warning")
            self.assertTrue(strict.failed)
            # Config fail_on beats the profile default.
            configured = scan(repo.root, Config(profile="strict", fail_on="error"))
            self.assertEqual(configured.fail_on, "error")
            self.assertFalse(configured.failed)

    def test_invalid_profile_in_config_raises_profile_error(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "x = 1\n")
            with self.assertRaises(ProfileError):
                scan(repo.root, Config(profile="nope"))

    def test_use_suppressions_false_keeps_everything(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            config = Config(
                baseline="missing.json",  # would be an error if baseline were loaded
                suppressions=(Suppression(rule="TST001", reason="known"),),
            )
            report = scan(repo.root, config, use_suppressions=False)
            self.assertIn("TST001", {finding.rule for finding in report.findings})
            self.assertEqual(report.suppressed, [])
            with self.assertRaises(Exception) as ctx:
                scan(repo.root, config)
            self.assertIn("baseline file not found", str(ctx.exception))

    def test_extra_excludes_remove_paths_from_change_set(self) -> None:
        with GitRepo() as repo:
            repo.write("src/orders.py", "def validate():\n    return True\n")
            repo.write("artifact.json", '{"generated": true}\n')
            report = scan(repo.root, extra_excludes=("artifact.json",))
            self.assertNotIn("artifact.json", report.changes.paths())
            self.assertIn("src/orders.py", report.changes.paths())
            complete = scan(repo.root)
            self.assertIn("artifact.json", complete.changes.paths())

    def test_conflicting_source_options_raise_git_error(self) -> None:
        with GitRepo() as repo:
            with self.assertRaises(GitError) as ctx:
                scan(repo.root, staged=True, base="main")
            self.assertIn("choose only one", str(ctx.exception))

    def test_base_and_staged_modes(self) -> None:
        with GitRepo({"src/orders.py": "def validate():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def validate():\n    return 2\n")
            unstaged = scan(repo.root, staged=True)
            self.assertEqual(unstaged.mode, "staged")
            self.assertEqual(unstaged.changes.paths(), set())
            repo.stage()
            staged = scan(repo.root, staged=True)
            self.assertEqual(staged.mode, "staged")
            self.assertEqual(staged.changes.paths(), {"src/orders.py"})
            base = scan(repo.root, base="HEAD")
            self.assertEqual(base.mode, "base")
            self.assertEqual(base.changes.paths(), {"src/orders.py"})
            self.assertIn("HEAD", base.label)


if __name__ == "__main__":
    unittest.main()
