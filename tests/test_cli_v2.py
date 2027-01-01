"""Tests for v2 CLI commands and flags: profiles, doctor, baseline, graph, impact, formats."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof import __version__
from ctxproof.catalog import RULES
from ctxproof.config import Config, load_config
from ctxproof.languages import LANGUAGES
from ctxproof.profiles import PROFILES
from ctxproof.rules import registered_rule_ids
from tests.helpers import GitRepo, invoke


class ProfileCliTests(unittest.TestCase):
    def test_profile_flag_filters_rules_and_sets_threshold(self) -> None:
        with GitRepo({"src/orders.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def run():\n    return 2\n")
            base_code, base_out, _ = invoke(
                ["-C", str(repo.root), "check", "--format", "json"]
            )
            self.assertEqual(base_code, 0)
            base = json.loads(base_out)
            self.assertIn("TST001", {f["rule"] for f in base["findings"]})
            self.assertEqual(base["summary"]["profile"], "default")
            self.assertEqual(base["summary"]["fail_on"], "error")

            strict_code, strict_out, _ = invoke(
                ["-C", str(repo.root), "check", "--profile", "strict", "--format", "json"]
            )
            self.assertEqual(strict_code, 1)
            strict = json.loads(strict_out)
            self.assertEqual(strict["summary"]["profile"], "strict")
            self.assertEqual(strict["summary"]["fail_on"], "warning")
            self.assertEqual(strict["summary"]["result"], "fail")

            security_code, security_out, _ = invoke(
                ["-C", str(repo.root), "check", "--profile", "security", "--format", "json"]
            )
            security = json.loads(security_out)
            self.assertEqual(security_code, 0)
            self.assertEqual(security["summary"]["profile"], "security")
            self.assertEqual(security["findings"], [])
            expected_enabled = [
                rule_id
                for rule_id in registered_rule_ids()
                if rule_id not in PROFILES["security"].ignore_rules
            ]
            self.assertEqual(security["analysis"]["rules_enabled"], expected_enabled)
            self.assertEqual(security["analysis"]["expired_suppressions"], 0)
            self.assertIn("Python", {entry["language"] for entry in security["analysis"]["languages"]})

            bad_code, _, bad_err = invoke(
                ["-C", str(repo.root), "check", "--profile", "paranoid"]
            )
            self.assertEqual(bad_code, 2)
            self.assertIn("unknown profile", bad_err)

    def test_fail_on_precedence_cli_over_env_over_config_over_profile(self) -> None:
        with GitRepo({"src/orders.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def run():\n    return 2\n")
            args = ["-C", str(repo.root), "check", "--format", "json"]

            code, out, _ = invoke([*args, "--fail-on", "warning"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["summary"]["fail_on"], "warning")

            with mock.patch.dict(os.environ, {"CTXPROOF_FAIL_ON": "warning"}):
                code, out, _ = invoke(args)
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(out)["summary"]["fail_on"], "warning")
                # CLI overrides the environment.
                code, out, _ = invoke([*args, "--fail-on", "error"])
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["summary"]["fail_on"], "error")
                # strict profile default would be warning, env still wins when no CLI flag.
                env_error = {"CTXPROOF_FAIL_ON": "error"}
                with mock.patch.dict(os.environ, env_error):
                    code, out, _ = invoke([*args, "--profile", "strict"])
                    self.assertEqual(code, 0)
                    self.assertEqual(json.loads(out)["summary"]["fail_on"], "error")

            repo.write(".ctxproof.toml", '[ctxproof]\nfail_on = "warning"\n')
            code, out, _ = invoke(args)
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["summary"]["fail_on"], "warning")
            code, out, _ = invoke([*args, "--fail-on", "never"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["summary"]["fail_on"], "never")

            repo.write(
                ".ctxproof.toml",
                '[ctxproof]\nprofile = "strict"\n',
            )
            code, out, _ = invoke(args)
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["summary"]["profile"], "strict")

    def test_config_profile_flag_overrides_config_and_env(self) -> None:
        with GitRepo({"src/orders.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def run():\n    return 2\n")
            repo.write(".ctxproof.toml", '[ctxproof]\nprofile = "security"\n')
            args = ["-C", str(repo.root), "check", "--format", "json"]
            code, out, _ = invoke(args)
            self.assertEqual(json.loads(out)["summary"]["profile"], "security")
            self.assertEqual(json.loads(out)["findings"], [])
            with mock.patch.dict(os.environ, {"CTXPROOF_PROFILE": "strict"}):
                code, out, _ = invoke(args)
                self.assertEqual(json.loads(out)["summary"]["profile"], "strict")
                self.assertEqual(code, 1)
                code, out, _ = invoke([*args, "--profile", "security"])
                self.assertEqual(json.loads(out)["summary"]["profile"], "security")
                self.assertEqual(code, 0)

    def test_invalid_config_and_env_return_two(self) -> None:
        with GitRepo() as repo:
            repo.write(".ctxproof.toml", "tool = 'other'\n")
            code, _, err = invoke(["-C", str(repo.root), "check"])
            self.assertEqual(code, 2)
            self.assertIn("unknown top-level key", err)
            repo.write(".ctxproof.toml", "[ctxproof]\n")
            with mock.patch.dict(os.environ, {"CTXPROOF_FAIL_ON": "sometimes"}):
                code, _, err = invoke(["-C", str(repo.root), "check"])
            self.assertEqual(code, 2)
            self.assertIn("CTXPROOF_FAIL_ON", err)


class RulesCliTests(unittest.TestCase):
    def test_rules_table_json_and_explain(self) -> None:
        code, out, err = invoke(["rules"])
        self.assertEqual(code, 0, err)
        self.assertIn("CONFIDENCE", out)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 1 + len(RULES))
        self.assertIn("SEC001", out)
        self.assertIn("AST002", out)

        code, out, _ = invoke(["rules", "--json"])
        payload = json.loads(out)
        self.assertEqual(len(payload), len(RULES))
        by_id = {rule["id"]: rule for rule in payload}
        self.assertEqual(by_id["SEC001"]["confidence"], "high")
        self.assertEqual(by_id["SEC001"]["category"], "security")
        self.assertIn("confidence", payload[0])

        code, out, err = invoke(["explain", "sec001"])
        self.assertEqual(code, 0, err)
        self.assertIn("SEC001", out)
        self.assertIn("Confidence high", out)
        self.assertIn("security", out)
        self.assertIn("Disable", out)
        self.assertIn("Suppress", out)

        code, _, err = invoke(["explain", "NOPE"])
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", err)


class DoctorAndInitCliTests(unittest.TestCase):
    def test_doctor_json_in_repository(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(
                ".ctxproof.toml",
                '[ctxproof]\nprofile = "strict"\nbaseline = ".ctxproof-baseline.json"\n'
                "[[ctxproof.suppress]]\nrule = 'DOC003'\nreason = 'legacy'\nexpires = '2020-01-01'\n",
            )
            code, out, err = invoke(["-C", str(repo.root), "doctor", "--json"])
            self.assertEqual(code, 0, err)
            info = json.loads(out)
            self.assertEqual(info["tool"], "ctxproof")
            self.assertEqual(info["version"], __version__)
            self.assertEqual(info["schema"], 1)
            self.assertEqual(info["network"], {"used": False})
            self.assertTrue(info["git"]["available"])
            self.assertTrue(info["repository"]["git_work_tree"])
            self.assertEqual(Path(info["repository"]["root"]).resolve(), repo.root.resolve())
            self.assertEqual(info["repository"]["head"], repo.git("rev-parse", "HEAD").strip())
            self.assertTrue(info["config"]["ok"])
            self.assertEqual(info["config"]["profile"], "strict")
            self.assertEqual(info["config"]["fail_on"], "warning")
            self.assertEqual(info["config"]["baseline"], ".ctxproof-baseline.json")
            self.assertEqual(info["config"]["suppressions"], 1)
            self.assertEqual(info["config"]["expired_suppressions"], 1)
            self.assertEqual(info["languages"]["registered"], len(LANGUAGES))
            self.assertEqual(len(info["languages"]["capability_matrix"]), len(LANGUAGES))
            self.assertIn("ast", info["languages"]["levels"])

            code, text, _ = invoke(["-C", str(repo.root), "doctor"])
            self.assertEqual(code, 0)
            self.assertIn(f"ctxproof {__version__} diagnostics", text)
            self.assertIn("not used (offline)", text)
            self.assertIn("AST: Python", text)

    def test_doctor_outside_repository_and_with_bad_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-doctor-") as tmp:
            code, out, _ = invoke(["-C", tmp, "doctor", "--json"])
            self.assertEqual(code, 0)
            info = json.loads(out)
            self.assertFalse(info["repository"]["git_work_tree"])
            self.assertFalse(info["config"]["ok"])
            self.assertIn("not inside a git working tree", info["config"]["error"])
            code, out, _ = invoke(["-C", tmp, "doctor"])
            self.assertEqual(code, 0)
            self.assertIn("not a git working tree", out)

        with GitRepo() as repo:
            repo.write(".ctxproof.toml", "[ctxproof\nbad")
            code, out, _ = invoke(["-C", str(repo.root), "doctor", "--json"])
            self.assertEqual(code, 0)
            info = json.loads(out)
            self.assertFalse(info["config"]["ok"])
            self.assertIn("cannot read config", info["config"]["error"])

    def test_init_template_loads_as_default_configuration(self) -> None:
        with GitRepo() as repo:
            code, out, err = invoke(["-C", str(repo.root), "init"])
            self.assertEqual(code, 0, err)
            self.assertIn("created .ctxproof.toml", out)
            config = load_config(repo.root, env={})
            self.assertEqual(config, Config())
            code, _, err = invoke(["-C", str(repo.root), "init"])
            self.assertEqual(code, 2)
            self.assertIn("already exists", err)
            code, _, err = invoke(["-C", str(repo.root), "init", "--force"])
            self.assertEqual(code, 0, err)


class GraphAndImpactCliTests(unittest.TestCase):
    def _repo(self) -> GitRepo:
        return GitRepo(
            {
                "src/pkg/__init__.py": "",
                "src/pkg/orders.py": "from .util import helper\n\ndef validate():\n    return helper()\n",
                "src/pkg/util.py": "def helper():\n    return 1\n",
                "src/pkg/api.py": "from .orders import validate\n",
                "tests/test_orders.py": "from src.pkg.api import validate\n",
                "docs/orders.md": "# Orders\n\nSee src/pkg/orders.py.\n",
            }
        )

    def test_graph_json_dot_and_output_file(self) -> None:
        with self._repo() as repo:
            code, out, err = invoke(["-C", str(repo.root), "graph"])
            self.assertEqual(code, 0, err)
            graph = json.loads(out)
            self.assertEqual(graph["schema"], 1)
            self.assertEqual(graph["unparsed"], [])
            node_paths = {node["path"] for node in graph["nodes"]}
            self.assertIn("src/pkg/orders.py", node_paths)
            edges = {(edge["from"], edge["to"]) for edge in graph["edges"]}
            self.assertIn(("src/pkg/orders.py", "src/pkg/util.py"), edges)
            self.assertIn(("src/pkg/api.py", "src/pkg/orders.py"), edges)
            self.assertIn(("tests/test_orders.py", "src/pkg/api.py"), edges)

            code, out, err = invoke(["-C", str(repo.root), "graph", "--format", "dot"])
            self.assertEqual(code, 0, err)
            self.assertTrue(out.startswith("digraph ctxproof {"))
            self.assertIn('"src/pkg/api.py" -> "src/pkg/orders.py";', out)

            target = repo.root / "graph.dot"
            code, out, err = invoke(
                ["-C", str(repo.root), "graph", "--format", "dot", "-o", str(target)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "")
            self.assertIn("wrote dot graph", err)
            self.assertIn("digraph ctxproof", target.read_text(encoding="utf-8"))

    def test_graph_respects_exclude(self) -> None:
        with self._repo() as repo:
            repo.write(".ctxproof.toml", '[ctxproof]\nexclude = ["tests/*"]\n')
            code, out, _ = invoke(["-C", str(repo.root), "graph"])
            self.assertEqual(code, 0)
            paths = {node["path"] for node in json.loads(out)["nodes"]}
            self.assertNotIn("tests/test_orders.py", paths)

    def test_impact_text_json_depth_and_errors(self) -> None:
        with self._repo() as repo:
            repo.write(
                "src/pkg/orders.py",
                "from .util import helper\n\ndef validate():\n    return helper() + 1\n",
            )
            code, out, err = invoke(["-C", str(repo.root), "impact"])
            self.assertEqual(code, 0, err)
            self.assertIn("ctxproof impact analysis", out)
            self.assertIn("Direct dependents (1)", out)
            self.assertIn("src/pkg/api.py", out)
            self.assertIn("tests/test_orders.py (distance 2)", out)
            self.assertIn("docs/orders.md", out)

            code, out, err = invoke(["-C", str(repo.root), "impact", "--format", "json"])
            self.assertEqual(code, 0, err)
            full = json.loads(out)
            self.assertEqual(full["changed"], ["src/pkg/orders.py"])
            self.assertEqual(full["direct_dependents"], ["src/pkg/api.py"])
            self.assertEqual(
                full["transitive_dependents"], [{"path": "tests/test_orders.py", "distance": 2}]
            )
            self.assertEqual(full["related_tests"], ["tests/test_orders.py"])
            self.assertEqual([entry["path"] for entry in full["related_docs"]], ["docs/orders.md"])

            code, out, err = invoke(["-C", str(repo.root), "impact", "--format", "json", "--depth", "1"])
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertEqual(payload["changed"], ["src/pkg/orders.py"])
            self.assertEqual(payload["direct_dependents"], ["src/pkg/api.py"])
            self.assertEqual(payload["transitive_dependents"], [])
            self.assertEqual(payload["related_tests"], ["tests/test_orders.py"])
            self.assertEqual([entry["path"] for entry in payload["related_docs"]], ["docs/orders.md"])

            code, _, err = invoke(["-C", str(repo.root), "impact", "--depth", "0"])
            self.assertEqual(code, 2)
            self.assertIn("--depth must be a positive integer", err)

            code, _, err = invoke(["-C", str(repo.root), "impact", "--base", "nope"])
            self.assertEqual(code, 2)
            self.assertIn("cannot resolve base ref", err)

            target = repo.root / "impact.json"
            code, out, err = invoke(["-C", str(repo.root), "impact", "--format", "json", "-o", str(target)])
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "")
            self.assertIn("wrote json impact report", err)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["changed"], ["src/pkg/orders.py"])


class FormatCliTests(unittest.TestCase):
    def test_html_and_junit_formats_with_output_and_exit_codes(self) -> None:
        with GitRepo({"src/orders.py": "def run():\n    return 1\n"}) as repo:
            repo.write("src/orders.py", "def run():\n    return 2\n")
            for fmt, marker in (("html", "<!DOCTYPE html>"), ("junit", "<?xml version=")):
                with self.subTest(fmt=fmt):
                    code, out, err = invoke(
                        ["-C", str(repo.root), "check", "--format", fmt]
                    )
                    self.assertEqual(code, 0, err)
                    self.assertTrue(out.startswith(marker))
            code, out, err = invoke(
                ["-C", str(repo.root), "check", "--profile", "strict", "--format", "html"]
            )
            self.assertEqual(code, 1)
            self.assertIn("FAIL", out)

            html_target = repo.root / "report.html"
            code, out, err = invoke(
                ["-C", str(repo.root), "check", "--format", "html", "-o", str(html_target)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "")
            self.assertIn("wrote html report", err)
            self.assertTrue(html_target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))

            junit_target = repo.root / "report.xml"
            code, _, err = invoke(
                ["-C", str(repo.root), "check", "--format", "junit", "-o", str(junit_target)]
            )
            self.assertEqual(code, 0, err)
            self.assertIn("wrote junit report", err)

    def test_scan_alias_and_color_flags(self) -> None:
        with GitRepo() as repo:
            code, out, err = invoke(["-C", str(repo.root), "scan", "--color", "never"])
            self.assertEqual(code, 0, err)
            self.assertIn("No findings.", out)
            self.assertNotIn("\x1b[", out)
            code, out, err = invoke(["-C", str(repo.root), "check", "--color", "always"])
            self.assertEqual(code, 0, err)
            self.assertIn("\x1b[", out)
            code, out, err = invoke(["-C", str(repo.root), "check", "--no-color"])
            self.assertNotIn("\x1b[", out)


if __name__ == "__main__":
    unittest.main()
