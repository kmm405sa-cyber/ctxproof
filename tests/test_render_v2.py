"""Tests for HTML/JUnit renderers, schema 2 fields and output-injection hardening."""

from __future__ import annotations

import json
import unittest
import xml.etree.ElementTree as ET

from ctxproof import __version__
from ctxproof.model import (
    ChangeSet,
    FileChange,
    Finding,
    Line,
    Report,
    SuppressedFinding,
)
from ctxproof.render import (
    render,
    render_html,
    render_json,
    render_junit,
    render_markdown,
    render_sarif,
    render_text,
)


def _report(
    findings: list[Finding],
    *,
    fail_on: str = "error",
    suppressed: list[SuppressedFinding] | None = None,
    analysis: dict | None = None,
    repository: str = "demo",
    label: str = "working tree vs HEAD",
    profile: str = "default",
) -> Report:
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
        label=label,
    )
    return Report(
        repository=repository,
        mode="worktree",
        label=label,
        changes=changes,
        findings=findings,
        fail_on=fail_on,
        profile=profile,
        suppressed=suppressed or [],
        analysis=analysis or {},
    )


ERROR = Finding(rule="SP001", message="hardcoded secret", file="src/config.py", line=14)
WARNING = Finding(rule="TST001", message="no matching test file", file="src/billing.py")
INFO = Finding(rule="DOC003", message="source changed without docs")


class Schema2Tests(unittest.TestCase):
    def test_json_schema_2_shape(self) -> None:
        suppressed = [SuppressedFinding(finding=ERROR, source="config", reason="fixture")]
        report = _report([WARNING, INFO], suppressed=suppressed, profile="strict", fail_on="warning")
        payload = json.loads(render_json(report))
        self.assertEqual(payload["schema"], 2)
        summary = payload["summary"]
        for key in (
            "profile",
            "suppressed",
            "risk_score",
            "risk_level",
            "errors",
            "warnings",
            "infos",
            "score",
            "grade",
            "result",
            "fail_on",
        ):
            self.assertIn(key, summary)
        self.assertEqual(summary["profile"], "strict")
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(summary["risk_score"], payload["assessment"]["score"])
        self.assertEqual(summary["risk_level"], payload["assessment"]["level"])
        self.assertEqual(payload["assessment"]["methodology"], "ctxproof-risk-v1")
        self.assertEqual(payload["suppressed"][0]["source"], "config")
        self.assertEqual(payload["suppressed"][0]["finding"]["rule"], "SP001")
        self.assertIn("analysis", payload)
        self.assertIsInstance(payload["analysis"], dict)
        finding = payload["findings"][0]
        self.assertIn("confidence", finding)
        self.assertRegex(finding["fingerprint"], r"^[0-9a-f]{16}$")

    def test_fingerprint_is_stable_across_line_changes(self) -> None:
        first = Finding(rule="SP001", message="hardcoded secret", file="src/a.py", line=3)
        second = Finding(rule="SP001", message="hardcoded secret", file="src/a.py", line=300)
        self.assertEqual(first.fingerprint, second.fingerprint)
        other = Finding(rule="SP001", message="hardcoded secret", file="src/b.py", line=3)
        self.assertNotEqual(first.fingerprint, other.fingerprint)
        self.assertEqual(len(first.fingerprint), 16)

    def test_text_profile_and_suppressed_lines(self) -> None:
        suppressed = [SuppressedFinding(finding=ERROR, source="baseline", reason="known")]
        plain = render_text(_report([INFO]))
        self.assertNotIn("Profile", plain)
        self.assertNotIn("Suppressed", plain)
        profile_line = render_text(_report([INFO], profile="security"))
        self.assertIn("Profile", profile_line)
        self.assertIn("security", profile_line)
        with_suppressed = render_text(_report([INFO], suppressed=suppressed))
        self.assertIn("Suppressed", with_suppressed)
        self.assertIn("config 0, baseline 1", with_suppressed)
        self.assertIn("Risk", with_suppressed)

    def test_markdown_and_sarif_include_suppressed_and_risk(self) -> None:
        suppressed = [SuppressedFinding(finding=ERROR, source="config", reason="fixture reason")]
        report = _report([INFO], suppressed=suppressed)
        markdown = render_markdown(report)
        self.assertIn("## Suppressed findings", markdown)
        self.assertIn("fixture reason", markdown)
        self.assertIn("**Confidence:** `low`", markdown)
        self.assertIn("**Fingerprint:**", markdown)
        sarif = json.loads(render_sarif(report))
        run = sarif["runs"][0]
        self.assertEqual(run["properties"]["suppressed"], 1)
        self.assertEqual(run["properties"]["riskLevel"], report.assessment()["level"])
        self.assertEqual(run["results"][0]["partialFingerprints"]["ctxproof/v1"], INFO.fingerprint)
        self.assertEqual(run["results"][0]["properties"]["confidence"], INFO.confidence)
        rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(rules["SP001"]["properties"]["confidence"], "high")
        self.assertEqual(rules["SP001"]["properties"]["severity"], "error")


class HtmlRendererTests(unittest.TestCase):
    def test_html_is_self_contained_and_deterministic(self) -> None:
        report = _report(
            [ERROR, WARNING, INFO],
            suppressed=[SuppressedFinding(finding=ERROR, source="config", reason="ok")],
            analysis={
                "languages": [{"language": "Python", "files": 1, "level": "ast"}],
                "rules_enabled": ["SP001", "TST001"],
            },
        )
        output = render_html(report)
        self.assertEqual(output, render_html(report))
        self.assertTrue(output.startswith("<!DOCTYPE html>"))
        self.assertIn("ctxproof", output)
        self.assertIn("FAIL", output)
        self.assertIn("SP001", output)
        self.assertIn("hardcoded secret", output)
        self.assertIn("Suppressed findings", output)
        self.assertIn("Analysis coverage", output)
        self.assertIn("Python", output)
        self.assertIn("<style>", output)
        self.assertIn("prefers-color-scheme: dark", output)
        self.assertNotIn("<script", output.lower())
        self.assertNotIn("javascript:", output.lower())
        self.assertNotIn("<link", output.lower())
        self.assertNotIn("http://", output)
        self.assertNotIn("https://", output)
        self.assertIn("</html>", output)

    def test_html_clean_report_and_escaping(self) -> None:
        clean = render_html(_report([]))
        self.assertIn("No findings.", clean)
        self.assertIn("PASS", clean)

        evil = Finding(
            rule="SP001",
            message="</script><script>alert(1)</script> \x1b[31m & <b>bold</b>",
            file='src/"><img src=x onerror=alert(1)>.py',
            line=7,
        )
        report = _report(
            [evil],
            suppressed=[
                SuppressedFinding(finding=evil, source="config", reason="<svg onload=alert(1)>")
            ],
            repository="repo</title><script>alert(2)</script>",
            label="diff <iframe src=javascript:alert(3)>",
            analysis={
                "languages": [{"language": "<img src=x onerror=alert(4)>", "files": 1, "level": "ast"}],
                "rules_enabled": ["SP001"],
            },
            profile="</style><script>alert(5)</script>",
        )
        output = render_html(report)
        lowered = output.lower()
        self.assertNotIn("<script", lowered)
        self.assertNotIn("<img", lowered)
        self.assertNotIn("<svg", lowered)
        self.assertNotIn("<iframe", lowered)
        self.assertNotIn("</style><script", lowered)
        self.assertNotIn("\x1b", output)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", output)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", output)
        self.assertIn("&lt;svg onload=alert(1)&gt;", output)
        # Still well-formed enough to parse as HTML-ish text and no raw tags from data.
        self.assertEqual(output.count("<script"), 0)

    def test_html_shows_risk_dimensions(self) -> None:
        report = _report([ERROR])
        output = render_html(report)
        self.assertIn("Risk assessment", output)
        self.assertIn("Security", output)
        self.assertIn("40/100", output)
        self.assertIn("high", output)


class JunitRendererTests(unittest.TestCase):
    def _parse(self, text: str) -> ET.Element:
        self.assertTrue(text.startswith('<?xml version="1.0" encoding="UTF-8"?>'))
        return ET.fromstring(text.encode("utf-8"))

    def test_junit_failure_semantics_follow_fail_on(self) -> None:
        report = _report([ERROR, WARNING, INFO], fail_on="error")
        root = self._parse(render_junit(report))
        suite = root.find("testsuite")
        self.assertIsNotNone(suite)
        self.assertEqual(suite.get("name"), "ctxproof")
        self.assertEqual(suite.get("tests"), "3")
        self.assertEqual(suite.get("failures"), "1")
        self.assertEqual(suite.get("errors"), "0")
        self.assertEqual(suite.get("skipped"), "0")
        cases = suite.findall("testcase")
        self.assertEqual(len(cases), 3)
        by_name = {case.get("name").split()[0]: case for case in cases}
        self.assertIsNotNone(by_name["SP001"].find("failure"))
        self.assertEqual(by_name["SP001"].find("failure").get("type"), "error")
        self.assertIsNone(by_name["TST001"].find("failure"))
        self.assertIsNotNone(by_name["TST001"].find("system-out"))
        self.assertIsNotNone(by_name["DOC003"].find("system-out"))
        self.assertEqual(by_name["SP001"].get("file"), "src/config.py")
        self.assertEqual(by_name["SP001"].get("line"), "14")

        warning_gate = self._parse(render_junit(_report([ERROR, WARNING, INFO], fail_on="warning")))
        self.assertEqual(warning_gate.find("testsuite").get("failures"), "2")

        never_gate = self._parse(render_junit(_report([ERROR], fail_on="never")))
        after = never_gate.find("testsuite")
        self.assertEqual(after.get("failures"), "0")
        self.assertIsNotNone(after.find("testcase").find("system-out"))

    def test_junit_properties(self) -> None:
        report = _report([ERROR], profile="strict", fail_on="warning")
        suite = self._parse(render_junit(report)).find("testsuite")
        props = {prop.get("name"): prop.get("value") for prop in suite.find("properties")}
        self.assertEqual(props["repository"], "demo")
        self.assertEqual(props["profile"], "strict")
        self.assertEqual(props["fail_on"], "warning")
        self.assertEqual(props["result"], "fail")
        self.assertEqual(props["score"], str(report.score))
        self.assertEqual(props["risk_level"], report.assessment()["level"])
        self.assertEqual(props["suppressed"], "0")

    def test_junit_clean_report_is_a_passing_testcase(self) -> None:
        root = self._parse(render_junit(_report([])))
        suite = root.find("testsuite")
        self.assertEqual(suite.get("tests"), "1")
        self.assertEqual(suite.get("failures"), "0")
        case = suite.find("testcase")
        self.assertEqual(case.get("name"), "no findings")
        self.assertIsNotNone(case.find("system-out"))
        self.assertIsNone(case.find("failure"))

    def test_junit_escapes_xml_and_strips_invalid_characters(self) -> None:
        evil = Finding(
            rule="SP001",
            message="bad\x00\x0b\x1f\ufffe\uffff text <tag> & \"quoted\"",
            file='src/<weird>&"name".py',
            line=2,
        )
        root = self._parse(render_junit(_report([evil])))
        suite = root.find("testsuite")
        case = suite.find("testcase")
        self.assertEqual(case.get("file"), 'src/<weird>&"name".py')
        failure = case.find("failure")
        self.assertIsNotNone(failure)
        self.assertIn("<tag>", failure.get("message"))
        self.assertIn("& \"quoted\"", failure.get("message"))
        self.assertNotIn("\x00", failure.text)
        self.assertNotIn("\ufffe", failure.text)
        # Every text field survives a parse round trip without XML-invalid characters.
        for element in root.iter():
            for value in list(element.attrib.values()) + ([element.text] if element.text else []):
                self.assertNotIn("\ufffe", value)
                self.assertTrue(
                    all(ord(ch) >= 0x20 or ch in "\n\t" for ch in value),
                    repr(value),
                )

    def test_render_dispatch_supports_html_and_junit(self) -> None:
        report = _report([ERROR])
        self.assertEqual(render(report, "html"), render_html(report))
        self.assertEqual(render(report, "junit"), render_junit(report))
        self.assertIn(f"v{__version__}", render_html(report))


if __name__ == "__main__":
    unittest.main()
