"""Tests for HTML/JUnit renderers, schema 2 fields and output-injection hardening."""

from __future__ import annotations

import json
import unittest
import xml.etree.ElementTree as ET

from ctxproof import __version__
from ctxproof.budgets import ResourceBudget
from ctxproof.config import Config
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
    render_github_annotations,
    render_html,
    render_json,
    render_junit,
    render_markdown,
    render_sarif,
    render_text,
)
from ctxproof.scanner import scan
from tests.helpers import GitRepo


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


class ExplainabilityAndLimitationsTests(unittest.TestCase):
    def test_scan_populates_capabilities_limitations_and_explanations(self) -> None:
        with GitRepo(
            {
                "src/app.py": "def run():\n    return 1\n",
                "web/handler.ts": "export function handle() { return 1; }\n",
                "data/settings.custom": "key=value\n",
            }
        ) as repo:
            repo.write(
                "src/app.py",
                "def run(payload):\n    return eval(payload)\n",
            )
            repo.write(
                "web/handler.ts",
                "export function handle() { try { work(); } catch (e) {} return 1; }\n",
            )
            repo.write("data/settings.custom", "key=changed\n")
            report = scan(repo.root)

        analysis = report.analysis
        caps = analysis["analyzer_capabilities"]
        self.assertIsInstance(caps["tree_sitter_available"], bool)
        self.assertGreaterEqual(caps["supported_parsers"], 16)
        self.assertIn("python", caps["parser_levels"]["ast-aware"])
        self.assertIn("typescript", caps["parser_levels"]["syntax-aware"])

        by_path = {entry["path"]: entry for entry in caps["changed_files"]}
        self.assertEqual(by_path["src/app.py"]["capability_level"], "ast-aware")
        self.assertEqual(by_path["src/app.py"]["parser_backend"], "python-stdlib-ast")
        self.assertEqual(by_path["web/handler.ts"]["capability_level"], "syntax-aware")
        self.assertEqual(by_path["web/handler.ts"]["parser_backend"], "ctxproof-lexer-v1")
        self.assertEqual(by_path["web/handler.ts"]["registered_language"], "TypeScript")
        self.assertEqual(by_path["data/settings.custom"]["capability_level"], "unsupported")
        self.assertEqual(by_path["data/settings.custom"]["parser_backend"], "none")
        self.assertEqual(
            caps["changed_by_level"],
            {"ast-aware": 1, "syntax-aware": 1, "unsupported": 1},
        )

        limitations = analysis["verification_limitations"]
        self.assertIsInstance(limitations, list)
        joined = "\n".join(limitations)
        self.assertIn("1 changed file(s) have unregistered extensions", joined)
        self.assertIn("Non-Python changed files (1)", joined)
        self.assertIn("without external compilation or typechecking", joined)
        self.assertIn("Passive static checks only", joined)

        explanations = analysis["finding_explanations"]
        self.assertEqual(len(explanations), len(report.findings))
        required_keys = {
            "rule",
            "fingerprint",
            "severity",
            "confidence",
            "category",
            "evidence_source",
            "remediation",
        }
        for finding, explanation in zip(report.findings, explanations):
            self.assertTrue(required_keys.issubset(set(explanation)))
            self.assertEqual(explanation["rule"], finding.rule)
            self.assertEqual(explanation["fingerprint"], finding.fingerprint)
            self.assertEqual(explanation["severity"], finding.severity)
            self.assertEqual(explanation["confidence"], finding.confidence)
            self.assertEqual(explanation["category"], finding.category)
            self.assertEqual(explanation["remediation"], finding.fix)
            self.assertEqual(
                set(finding.to_dict()),
                {
                    "rule",
                    "severity",
                    "category",
                    "title",
                    "file",
                    "line",
                    "message",
                    "fix",
                    "confidence",
                    "fingerprint",
                },
            )

        by_rule = {item["rule"]: item for item in explanations}
        self.assertEqual(by_rule["SEC001"]["evidence_source"], "python-stdlib-ast")
        self.assertEqual(by_rule["AST003"]["evidence_source"], "syntax-aware-lexer")
        self.assertEqual(by_rule["TST001"]["evidence_source"], "test-naming-convention")
        self.assertEqual(by_rule["DOC003"]["evidence_source"], "changeset-paths")

        payload = json.loads(render_json(report))
        self.assertEqual(payload["analysis"]["finding_explanations"], explanations)
        self.assertEqual(payload["analysis"]["verification_limitations"], limitations)
        self.assertEqual(payload["analysis"]["analyzer_capabilities"], caps)

    def test_verification_limitations_when_resource_budget_hit(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write("src/app.py", "def run():\n    return " + ("1 + " * 40) + "1\n")
            report = scan(repo.root, budget=ResourceBudget(max_file_bytes=20))
        self.assertFalse(report.analysis["coverage"]["coverage_complete"])
        limitations = "\n".join(report.analysis["verification_limitations"])
        self.assertIn("Coverage incomplete", limitations)

    def test_finding_explanations_preserve_same_fingerprint_across_lines(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            repo.write(
                "src/app.py",
                "x = 1\n# TODO\ny = 2\nz = 3\n# TODO\n",
            )
            report = scan(repo.root, Config(ignore=("TST001", "DOC003", "REPO001")))
        qlt2 = [f for f in report.findings if f.rule == "QLT002"]
        self.assertEqual(len(qlt2), 2)
        self.assertEqual(qlt2[0].fingerprint, qlt2[1].fingerprint)
        explanations = [
            e for e in report.analysis["finding_explanations"] if e["rule"] == "QLT002"
        ]
        self.assertEqual(len(explanations), 2)
        self.assertEqual([e["line"] for e in explanations], [2, 5])

    def test_markdown_and_html_render_capabilities_and_limitations_with_xss_safety(self) -> None:
        evil_caps = {
            "tree_sitter_available": False,
            "supported_parsers": 16,
            "changed_by_level": {"syntax-aware": 1},
            "changed_files": [
                {
                    "path": 'src/"><script>alert(1)</script>|pipe.ts',
                    "detected_language": "typescript",
                    "registered_language": "TypeScript<img src=x onerror=alert(2)>",
                    "capability_level": "syntax-aware",
                    "parser_backend": "ctxproof-lexer-v1",
                }
            ],
        }
        evil_limits = [
            '<script>alert(3)</script> & <svg onload=alert(4)> | pipe \x1b[31m',
            "Passive static checks only.",
        ]
        report = _report(
            [ERROR],
            analysis={
                "analyzer_capabilities": evil_caps,
                "verification_limitations": evil_limits,
            },
        )

        md = render_markdown(report)
        self.assertIn("## Analyzer capabilities", md)
        self.assertIn("## Verification limitations", md)
        self.assertNotIn("\x1b", md)
        self.assertIn("&lt;script&gt;alert(3)&lt;/script&gt;", md)
        self.assertIn("\\| pipe", md)

        html_out = render_html(report)
        self.assertEqual(html_out, render_html(report))
        self.assertIn("<h2>Analyzer capabilities</h2>", html_out)
        self.assertIn("<h2>Verification limitations</h2>", html_out)
        lowered = html_out.lower()
        self.assertNotIn("<script", lowered)
        self.assertNotIn("<img", lowered)
        self.assertNotIn("<svg", lowered)
        self.assertNotIn("javascript:", lowered)
        self.assertNotIn("http://", html_out)
        self.assertNotIn("https://", html_out)
        self.assertNotIn("\x1b", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", html_out)
        self.assertIn("&lt;script&gt;alert(3)&lt;/script&gt;", html_out)


class GithubAnnotationsTests(unittest.TestCase):
    def test_github_annotations_severities_locations_and_clean_report(self) -> None:
        self.assertEqual(render_github_annotations(_report([])), "")
        report = _report([ERROR, WARNING, INFO])
        output = render_github_annotations(report)
        self.assertEqual(render(report, "github"), output)
        lines = output.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(
            lines[0].startswith(
                "::error file=src/config.py,line=14,title=SP001%3A Hardcoded secret in added line::"
            )
        )
        self.assertTrue(
            lines[1].startswith(
                "::warning file=src/billing.py,title=TST001%3A Source changed without matching test::"
            )
        )
        self.assertNotIn(",line=", lines[1])
        self.assertTrue(
            lines[2].startswith(
                "::notice title=DOC003%3A Code changed without documentation update::"
            )
        )
        self.assertNotIn("file=", lines[2])

    def test_github_annotations_escaping_and_command_injection_safety(self) -> None:
        evil = Finding(
            rule="SP001",
            message="100% failed\r\nsecond line\n::error::spoofed\x1b[31m\u202e",
            file="src/dir:a,b%2/mod.py",
            line=9,
        )
        output = render_github_annotations(_report([evil]))
        lines = output.splitlines()
        self.assertEqual(len(lines), 1)
        line = lines[0]
        self.assertIn("file=src/dir%3Aa%2Cb%252/mod.py,", line)
        self.assertIn("line=9,", line)
        self.assertIn("title=SP001%3A Hardcoded secret in added line::", line)
        self.assertIn(
            "100%25 failed%0D%0Asecond line%0A::error::spoofed[31m",
            line,
        )
        self.assertNotIn("%250A", line)
        self.assertNotIn("%250D", line)
        self.assertNotIn("%253A", line)
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\u202e", line)

    def test_github_annotations_include_policy_and_rule_failures(self) -> None:
        report = _report(
            [],
            analysis={
                "rules_failed": [{"rule": "AST001", "error": "boom\nline2"}],
                "policy": {
                    "external_policy_applied": True,
                    "passed": False,
                    "violations": [{"code": "POL_FAIL", "message": "100% blocked\nreason"}],
                },
            },
        )
        lines = render_github_annotations(report).splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(
            lines[0],
            "::warning title=AST001%3A rule execution failure::boom%0Aline2",
        )
        self.assertEqual(
            lines[1],
            "::error title=policy%3A POL_FAIL::100%25 blocked%0Areason",
        )


if __name__ == "__main__":
    unittest.main()
