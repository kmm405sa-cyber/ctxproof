"""Tests for scoring, grades and the four output renderers."""

from __future__ import annotations

import json
import unittest

from ctxproof import __version__
from ctxproof.catalog import RULES
from ctxproof.model import (
    ChangeSet,
    FileChange,
    Finding,
    Line,
    Report,
    grade_for,
    score_findings,
)
from ctxproof.render import (
    render,
    render_json,
    render_markdown,
    render_sarif,
    render_text,
)


def _report(findings: list[Finding], *, fail_on: str = "error") -> Report:
    changes = ChangeSet(
        files=[
            FileChange(
                path="src/app.py",
                status="modified",
                added=[Line(2, "x = 2")],
                removed=[Line(2, "x = 1")],
            )
        ],
        mode="worktree",
        label="working tree vs HEAD",
    )
    return Report(
        repository="demo",
        mode="worktree",
        label="working tree vs HEAD",
        changes=changes,
        findings=findings,
        fail_on=fail_on,
    )


class ScoreTests(unittest.TestCase):
    def test_weights_and_floor(self) -> None:
        error = Finding(rule="SP001", message="secret", file="a", line=1)
        warning = Finding(rule="TST001", message="test", file="b")
        info = Finding(rule="DOC003", message="doc")
        self.assertEqual(score_findings([]), 100)
        self.assertEqual(score_findings([error]), 85)
        self.assertEqual(score_findings([error, warning, info]), 79)
        self.assertEqual(score_findings([error] * 10), 0)

    def test_grades(self) -> None:
        self.assertEqual(grade_for(100), "A")
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(89), "B")
        self.assertEqual(grade_for(80), "B")
        self.assertEqual(grade_for(79), "C")
        self.assertEqual(grade_for(70), "C")
        self.assertEqual(grade_for(69), "D")
        self.assertEqual(grade_for(60), "D")
        self.assertEqual(grade_for(59), "F")
        self.assertEqual(grade_for(0), "F")

    def test_fail_thresholds(self) -> None:
        warning = Finding(rule="TST001", message="w", file="a")
        info = Finding(rule="DOC003", message="i")
        error = Finding(rule="SP001", message="e", file="a", line=1)
        self.assertFalse(_report([warning, info], fail_on="error").failed)
        self.assertTrue(_report([warning, info], fail_on="warning").failed)
        self.assertFalse(_report([info], fail_on="warning").failed)
        self.assertFalse(_report([info], fail_on="error").failed)
        self.assertTrue(_report([info], fail_on="info").failed)
        self.assertFalse(_report([error], fail_on="never").failed)
        self.assertTrue(_report([error], fail_on="error").failed)

    def test_finding_sort_order(self) -> None:
        findings = [
            Finding(rule="TST001", message="w", file="b.py"),
            Finding(rule="SP001", message="e", file="a.py", line=10),
            Finding(rule="DOC003", message="i"),
            Finding(rule="DOC001", message="e2", file="README.md", line=3),
        ]
        ordered = sorted(findings, key=Finding.sort_key)
        self.assertEqual(
            [(f.rule, f.file) for f in ordered],
            [
                ("DOC001", "README.md"),
                ("SP001", "a.py"),
                ("TST001", "b.py"),
                ("DOC003", None),
            ],
        )


class RendererTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = [
            Finding(rule="SP001", message="possible AWS access key ID added (value hidden)", file="src/config.py", line=14),
            Finding(rule="DOC001", message="broken relative link: docs/setup.md", file="README.md", line=18),
            Finding(rule="TST001", message="no matching test file found for 'billing.py'", file="src/billing.py"),
            Finding(rule="DOC003", message="1 source file(s) changed without a documentation update (src/billing.py)"),
        ]
        self.report = _report(self.findings)

    def test_text_plain_contains_expected_sections(self) -> None:
        output = render_text(self.report, color=False)
        self.assertNotIn("\x1b[", output)
        self.assertIn("ctxproof", output)
        self.assertIn("working tree vs HEAD", output)
        self.assertIn("ERROR  SP001", output)
        self.assertIn("ERROR  DOC001", output)
        self.assertIn("WARN   TST001", output)
        self.assertIn("INFO   DOC003", output)
        self.assertIn("src/config.py:14", output)
        self.assertIn("repository", output)
        self.assertIn("2 errors \u00b7 1 warning \u00b7 1 info", output)
        self.assertIn("64/100 (D)", output)
        self.assertIn("FAIL", output)
        self.assertIn("fail-on: error", output)

    def test_text_colored_has_ansi_and_resets(self) -> None:
        output = render_text(self.report, color=True)
        self.assertIn("\x1b[", output)
        self.assertIn("\x1b[0m", output)
        self.assertIn("SP001", output)

    def test_text_clean_report(self) -> None:
        clean = _report([])
        output = render_text(clean)
        self.assertIn("No findings.", output)
        self.assertIn("100/100 (A)", output)
        self.assertIn("PASS", output)
        self.assertNotIn("ERROR", output)

    def test_markdown_report(self) -> None:
        report = _report(
            [Finding(rule="SP001", message="weird | pipe", file="src/a.py", line=3)]
        )
        output = render_markdown(report)
        self.assertIn("# ctxproof report", output)
        self.assertIn("**Result:** `FAIL`", output)
        self.assertIn("weird \\| pipe", output)
        self.assertIn("`src/a.py:3`", output)
        self.assertIn("### 1. Hardcoded secret in added line (`SP001`)", output)
        clean_output = render_markdown(_report([]))
        self.assertIn("No findings.", clean_output)
        self.assertIn("**Result:** `PASS`", clean_output)

    def test_json_report(self) -> None:
        payload = json.loads(render_json(self.report))
        self.assertEqual(payload["tool"], "ctxproof")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["summary"]["errors"], 2)
        self.assertEqual(payload["summary"]["warnings"], 1)
        self.assertEqual(payload["summary"]["infos"], 1)
        self.assertEqual(payload["summary"]["score"], 64)
        self.assertEqual(payload["summary"]["grade"], "D")
        self.assertEqual(payload["summary"]["result"], "fail")
        self.assertEqual(payload["findings"][0]["rule"], "SP001")
        self.assertEqual(payload["findings"][0]["line"], 14)
        repo_level = [f for f in payload["findings"] if f["rule"] == "DOC003"][0]
        self.assertIsNone(repo_level["file"])
        self.assertIsNone(repo_level["line"])

    def test_sarif_report_structure(self) -> None:
        report = _report(
            [
                Finding(rule="SP001", message="secret", file="docs/my file.md", line=2),
                Finding(rule="TST001", message="warn", file="src/a.py"),
                Finding(rule="DOC003", message="info"),
            ]
        )
        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "ctxproof")
        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["informationUri"], "https://github.com/kmm405sa-cyber/ctxproof")
        self.assertEqual(len(driver["rules"]), len(RULES))
        self.assertEqual(len(driver["rules"]), len({rule["id"] for rule in driver["rules"]}))
        by_id = {rule["id"]: rule for rule in driver["rules"]}
        self.assertEqual(by_id["SP001"]["defaultConfiguration"]["level"], "error")
        self.assertEqual(by_id["TST001"]["defaultConfiguration"]["level"], "warning")
        self.assertEqual(by_id["DOC003"]["defaultConfiguration"]["level"], "note")
        results = {result["ruleId"]: result for result in run["results"]}
        self.assertEqual(results["SP001"]["level"], "error")
        self.assertEqual(results["TST001"]["level"], "warning")
        self.assertEqual(results["DOC003"]["level"], "note")
        self.assertNotIn("locations", results["DOC003"])
        uri = results["SP001"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "docs/my%20file.md")
        region = results["SP001"]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region, {"startLine": 2})
        self.assertNotIn("region", results["TST001"]["locations"][0]["physicalLocation"])
        self.assertEqual(run["properties"]["score"], report.score)
        self.assertEqual(run["properties"]["result"], report.result)
        for result in run["results"]:
            self.assertEqual(driver["rules"][result["ruleIndex"]]["id"], result["ruleId"])

    def test_render_dispatcher_and_unknown_format(self) -> None:
        self.assertEqual(render(self.report, "json"), render_json(self.report))
        self.assertEqual(render(self.report, "markdown"), render_markdown(self.report))
        self.assertEqual(render(self.report, "sarif"), render_sarif(self.report))
        self.assertEqual(render(self.report, "text", color=False), render_text(self.report))
        with self.assertRaises(ValueError):
            render(self.report, "xml")


if __name__ == "__main__":
    unittest.main()
