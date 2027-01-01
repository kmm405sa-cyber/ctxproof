"""End-to-end CLI tests against real temporary git repositories."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from ctxproof import __version__, cli
from ctxproof.catalog import RULES
from ctxproof.config import load_config
from tests.helpers import GitRepo, invoke


class CliBasicsTests(unittest.TestCase):
    def test_version_flag(self) -> None:
        import contextlib
        import io

        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"ctxproof {__version__}", out.getvalue())

    def test_no_command_prints_help(self) -> None:
        code, out, _ = invoke([])
        self.assertEqual(code, 0)
        self.assertIn("usage: ctxproof", out)

    def test_rules_table_and_json(self) -> None:
        code, out, _ = invoke(["rules"])
        self.assertEqual(code, 0)
        for rule_id in RULES:
            self.assertIn(rule_id, out)
        self.assertIn("SEVERITY", out)

        code, out, _ = invoke(["rules", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(len(payload), len(RULES))
        self.assertEqual(
            set(payload[0]),
            {"id", "title", "severity", "category", "summary", "fix", "confidence"},
        )

    def test_explain_known_and_unknown(self) -> None:
        code, out, _ = invoke(["explain", "sp001"])
        self.assertEqual(code, 0)
        self.assertIn("SP001", out)
        self.assertIn("Severity   error", out)
        self.assertIn("Security & secrets", out)

        code, out, err = invoke(["explain", "ZZ999"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unknown rule", err)

    def test_clean_repository_passes_with_top_score(self) -> None:
        with GitRepo() as repo:
            code, out, _ = invoke(["-C", str(repo.root), "check"])
            self.assertEqual(code, 0)
            self.assertIn("No findings.", out)
            self.assertIn("100/100 (A)", out)
            self.assertIn("PASS", out)

            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["result"], "pass")
            self.assertEqual(payload["summary"]["score"], 100)
            self.assertEqual(payload["findings"], [])

    def test_fail_exit_code_and_json_schema(self) -> None:
        with GitRepo() as repo:
            repo.write(".env", "API_KEY=abcd1234efgh5678\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["tool"], "ctxproof")
            self.assertEqual(payload["schema"], 2)
            rules = [finding["rule"] for finding in payload["findings"]]
            self.assertIn("SP001", rules)
            self.assertIn("SP002", rules)
            summary = payload["summary"]
            self.assertEqual(summary["result"], "fail")
            self.assertLess(summary["score"], 100)
            self.assertNotIn("abcd1234efgh5678", out)

    def test_fail_on_thresholds(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.py", "x = 1\n")
            # TST001 warning + DOC003 info, no errors.
            for option, expected in (
                ("error", 0),
                ("warning", 1),
                ("info", 1),
                ("never", 0),
            ):
                with self.subTest(option=option):
                    code, _, _ = invoke(
                        ["-C", str(repo.root), "check", "--fail-on", option, "--format", "json"]
                    )
                    self.assertEqual(code, expected)

    def test_fail_on_never_with_errors(self) -> None:
        with GitRepo() as repo:
            repo.write(".env", "DEBUG=true\n")
            code, out, _ = invoke(
                ["-C", str(repo.root), "check", "--fail-on", "never", "--format", "json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertGreater(payload["summary"]["errors"], 0)
            self.assertEqual(payload["summary"]["result"], "pass")
            self.assertLess(payload["summary"]["score"], 100)


class CliDiffModeTests(unittest.TestCase):
    def test_staged_excludes_unstaged_and_untracked(self) -> None:
        with GitRepo() as repo:
            repo.write("src/staged_change.py", "# TODO: staged\n")
            repo.stage()
            repo.write("src/unstaged_change.py", "# TODO: unstaged\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--staged", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            files = {finding["file"] for finding in payload["findings"]}
            self.assertIn("src/staged_change.py", files)
            self.assertNotIn("src/unstaged_change.py", files)
            self.assertIn("staged", payload["diff"]["label"])

            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            payload = json.loads(out)
            files = {finding["file"] for finding in payload["findings"]}
            self.assertIn("src/staged_change.py", files)
            self.assertIn("src/unstaged_change.py", files)

    def test_base_and_range_on_feature_branch(self) -> None:
        with GitRepo() as repo:
            repo.git("checkout", "-q", "-b", "feature")
            repo.commit(
                {
                    "src/feature.py": "# TODO: finish feature\n",
                    "README.md": "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nFeature branch.\n",
                },
                "feature work",
            )
            repo.write("src/wip.py", "# TODO: work in progress\n")
            code, out, _ = invoke(
                ["-C", str(repo.root), "check", "--base", "main", "--format", "json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            files = {finding["file"] for finding in payload["findings"]}
            self.assertIn("src/feature.py", files)
            self.assertIn("src/wip.py", files)
            self.assertEqual(payload["diff"]["mode"], "base")

            code, out, _ = invoke(
                ["-C", str(repo.root), "check", "--range", "main..HEAD", "--format", "json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            files = {finding["file"] for finding in payload["findings"]}
            self.assertIn("src/feature.py", files)
            self.assertNotIn("src/wip.py", files)
            self.assertEqual(payload["diff"]["mode"], "range")

    def test_invalid_base_and_range_return_two(self) -> None:
        with GitRepo() as repo:
            code, _, err = invoke(["-C", str(repo.root), "check", "--base", "no-such-ref"])
            self.assertEqual(code, 2)
            self.assertIn("cannot resolve base ref", err)

            code, _, err = invoke(["-C", str(repo.root), "check", "--range", "nope..HEAD"])
            self.assertEqual(code, 2)
            self.assertIn("invalid --range", err)

    def test_staged_and_base_are_mutually_exclusive(self) -> None:
        with GitRepo() as repo:
            with self.assertRaises(SystemExit) as ctx:
                invoke(["-C", str(repo.root), "check", "--staged", "--base", "main"])
            self.assertEqual(ctx.exception.code, 2)

    def test_untracked_files_are_checked_by_default(self) -> None:
        with GitRepo() as repo:
            repo.write("lib/new_util.py", "# TODO: untracked\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            files = {finding["file"] for finding in json.loads(out)["findings"]}
            self.assertIn("lib/new_util.py", files)

    def test_binary_untracked_file_is_counted_not_decoded(self) -> None:
        with GitRepo() as repo:
            repo.write_bytes("assets/blob.bin", b"\x00\x01\x02\x00binary")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["files"], 1)

    def test_empty_repository_without_commits(self) -> None:
        with GitRepo(readme=False, commit=False) as repo:
            repo.write("app.py", "print('hello')\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            rules = {finding["rule"] for finding in payload["findings"]}
            self.assertIn("REPO001", rules)
            self.assertEqual(payload["summary"]["files"], 1)
            self.assertEqual(payload["diff"]["mode"], "worktree")

    def test_empty_repository_staged_only(self) -> None:
        with GitRepo(readme=False, commit=False) as repo:
            repo.write("app.py", "print('hello')\n")
            repo.stage()
            code, out, _ = invoke(["-C", str(repo.root), "check", "--staged", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["files"], 1)


class CliOutputTests(unittest.TestCase):
    def test_output_file_and_no_stdout(self) -> None:
        with GitRepo() as repo:
            repo.write(".env", "DEBUG=true\n")
            out_file = repo.root / "reports" / "out.md"
            out_file.parent.mkdir()
            code, out, err = invoke(
                [
                    "-C",
                    str(repo.root),
                    "check",
                    "--format",
                    "markdown",
                    "--output",
                    str(out_file),
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("wrote markdown report", err)
            text = out_file.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("# ctxproof report"))
            self.assertNotIn("\x1b[", text)

    def test_markdown_format_contents(self) -> None:
        with GitRepo() as repo:
            repo.write(".env", "DEBUG=true\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "markdown"])
            self.assertEqual(code, 1)
            self.assertIn("# ctxproof report", out)
            self.assertIn("**Result:** `FAIL`", out)
            self.assertIn("### 1.", out)
            self.assertIn("**Fix:**", out)

    def test_sarif_format_structure(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.py", "x = 1\n")
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "sarif"])
            self.assertEqual(code, 0)
            sarif = json.loads(out)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("sarif-2.1.0", sarif["$schema"])
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "ctxproof")
            self.assertEqual(len(run["tool"]["driver"]["rules"]), len(RULES))
            levels = {result["ruleId"]: result["level"] for result in run["results"]}
            self.assertEqual(levels["TST001"], "warning")
            self.assertEqual(levels["DOC003"], "note")
            for result in run["results"]:
                self.assertIn("ruleIndex", result)
                self.assertLess(result["ruleIndex"], len(run["tool"]["driver"]["rules"]))
            repo_level = [r for r in run["results"] if r["ruleId"] == "DOC003"][0]
            self.assertNotIn("locations", repo_level)
            file_level = [r for r in run["results"] if r["ruleId"] == "TST001"][0]
            location = file_level["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], "src/util.py")

    def test_color_flags(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.py", "x = 1\n")
            _, plain, _ = invoke(["-C", str(repo.root), "check", "--no-color"])
            self.assertNotIn("\x1b[", plain)
            _, never, _ = invoke(["-C", str(repo.root), "check", "--color", "never"])
            self.assertNotIn("\x1b[", never)
            code, colored, _ = invoke(
                ["-C", str(repo.root), "check", "--color", "always", "--fail-on", "never"]
            )
            self.assertEqual(code, 0)
            self.assertIn("\x1b[", colored)
            self.assertIn("\x1b[0m", colored)

    def test_no_color_environment_variable(self) -> None:
        with GitRepo() as repo:
            previous = os.environ.get("NO_COLOR")
            os.environ["NO_COLOR"] = "1"
            try:
                _, out, _ = invoke(["-C", str(repo.root), "check", "--color", "auto"])
            finally:
                if previous is None:
                    os.environ.pop("NO_COLOR", None)
                else:
                    os.environ["NO_COLOR"] = previous
            self.assertNotIn("\x1b[", out)


class CliConfigAndErrorTests(unittest.TestCase):
    def test_init_creates_config_and_refuses_overwrite(self) -> None:
        with GitRepo() as repo:
            code, out, _ = invoke(["-C", str(repo.root), "init"])
            self.assertEqual(code, 0)
            self.assertIn("created .ctxproof.toml", out)
            config_path = repo.root / ".ctxproof.toml"
            self.assertTrue(config_path.is_file())
            self.assertEqual(load_config(repo.root).ignore, ())

            code, _, err = invoke(["-C", str(repo.root), "init"])
            self.assertEqual(code, 2)
            self.assertIn("already exists", err)

            code, out, _ = invoke(["-C", str(repo.root), "init", "--force"])
            self.assertEqual(code, 0)
            self.assertIn("created", out)

    def test_repository_config_ignore_and_exclude(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.py", "# TODO: later\n")
            repo.write(".ctxproof.toml", '[ctxproof]\nignore = ["TST001", "DOC003", "QLT002"]\n')
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["findings"], [])

            (repo.root / ".ctxproof.toml").unlink()
            repo.write("src/generated/gen.py", "# TODO: generated\n")
            repo.write(".ctxproof.toml", '[ctxproof]\nexclude = ["src/generated/"]\n')
            code, out, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code, 0)
            files = {finding["file"] for finding in json.loads(out)["findings"]}
            self.assertNotIn("src/generated/gen.py", files)
            self.assertIn("src/util.py", files)

    def test_explicit_config_overrides_repository_config(self) -> None:
        with GitRepo() as repo:
            repo.write("src/util.py", "# TODO: later\n")
            repo.write(".ctxproof.toml", "[ctxproof]\nignore = []\n")
            external = repo.root / "custom.toml"
            external.write_text(
                '[ctxproof]\nignore = ["TST001", "DOC003"]\n', encoding="utf-8"
            )
            code, out, _ = invoke(
                ["-C", str(repo.root), "check", "--config", str(external), "--format", "json"]
            )
            self.assertEqual(code, 0)
            rules = {finding["rule"] for finding in json.loads(out)["findings"]}
            self.assertEqual(rules, {"QLT002"})

    def test_invalid_config_returns_two(self) -> None:
        with GitRepo() as repo:
            repo.write(".ctxproof.toml", "[ctxproof]\nignore = [\"NOPE\"]\n")
            code, _, err = invoke(["-C", str(repo.root), "check"])
            self.assertEqual(code, 2)
            self.assertIn("unknown rule ID", err)

    def test_missing_config_file_returns_two(self) -> None:
        with GitRepo() as repo:
            code, _, err = invoke(
                ["-C", str(repo.root), "check", "--config", str(repo.root / "missing.toml")]
            )
            self.assertEqual(code, 2)
            self.assertIn("config file not found", err)

    def test_directory_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-plain-") as tmp:
            code, _, err = invoke(["-C", tmp, "check"])
            self.assertEqual(code, 2)
            self.assertIn("not inside a git working tree", err)

            code, _, err = invoke(["-C", str(Path(tmp) / "missing"), "check"])
            self.assertEqual(code, 2)
            self.assertIn("path not found", err)

    def test_subprocess_entry_point(self) -> None:
        import subprocess

        project_root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, "-m", "ctxproof", "--version"],
            cwd=project_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), f"ctxproof {__version__}")


if __name__ == "__main__":
    unittest.main()
