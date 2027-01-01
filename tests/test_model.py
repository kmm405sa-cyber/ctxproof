"""Unit tests for the core data model: changes, findings, scoring and reports."""

from __future__ import annotations

import unittest

from ctxproof import __version__
from ctxproof.model import (
    EVIDENCE_SCHEMA_VERSION,
    FORMAT_CHOICES,
    JSON_SCHEMA_VERSION,
    ChangeSet,
    FileChange,
    Finding,
    Line,
    Report,
    SuppressedFinding,
    grade_for,
    score_findings,
)


def _changes() -> ChangeSet:
    return ChangeSet(
        files=[
            FileChange(
                path="src/new.py",
                status="added",
                added=[Line(1, "x = 1"), Line(2, "y = 2")],
            ),
            FileChange(
                path="src/moved.py",
                status="renamed",
                old_path="src/old.py",
                added=[Line(1, "x = 1")],
                removed=[Line(1, "x = 1")],
                similarity=90,
            ),
            FileChange(path="src/gone.py", status="deleted", removed=[Line(1, "x = 1")]),
        ],
        mode="worktree",
        label="working tree vs HEAD",
    )


class ChangeModelTests(unittest.TestCase):
    def test_file_change_properties(self) -> None:
        added, moved, deleted = _changes().files
        self.assertEqual(added.changed_lines, 2)
        self.assertTrue(added.is_new)
        self.assertFalse(added.is_deleted)
        self.assertEqual(moved.changed_lines, 2)
        self.assertFalse(moved.is_new)
        self.assertEqual(deleted.changed_lines, 1)
        self.assertTrue(deleted.is_deleted)

    def test_changeset_aggregates(self) -> None:
        changes = _changes()
        self.assertEqual(changes.files_changed, 3)
        self.assertEqual(changes.added, 3)
        self.assertEqual(changes.removed, 2)
        self.assertEqual(
            changes.paths(), {"src/new.py", "src/moved.py", "src/old.py", "src/gone.py"}
        )
        self.assertEqual(
            changes.added_lines_by_path(),
            {"src/new.py": {1, 2}, "src/moved.py": {1}, "src/gone.py": set()},
        )


class FindingModelTests(unittest.TestCase):
    def test_finding_properties_and_dict(self) -> None:
        finding = Finding(rule="SEC001", message="dynamic code evaluation added", file="a.py", line=5)
        self.assertEqual(
            finding.title, "Dangerous dynamic execution or unsafe deserialization added"
        )
        self.assertEqual(finding.severity, "error")
        self.assertEqual(finding.category, "security")
        self.assertEqual(finding.confidence, "high")
        self.assertTrue(finding.fix)
        payload = finding.to_dict()
        self.assertEqual(
            set(payload),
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
        self.assertEqual(payload["fingerprint"], finding.fingerprint)
        self.assertRegex(finding.fingerprint, r"^[0-9a-f]{16}$")

    def test_fingerprint_depends_on_rule_file_and_message_only(self) -> None:
        base = Finding(rule="SP001", message="secret", file="a.py", line=1)
        self.assertEqual(base.fingerprint, Finding(rule="SP001", message="secret", file="a.py", line=99).fingerprint)
        self.assertNotEqual(base.fingerprint, Finding(rule="SP001", message="other", file="a.py", line=1).fingerprint)
        self.assertNotEqual(base.fingerprint, Finding(rule="SP001", message="secret", file="b.py", line=1).fingerprint)
        self.assertNotEqual(base.fingerprint, Finding(rule="DOC003", message="secret", file="a.py", line=1).fingerprint)
        repo_level = Finding(rule="RSK001", message="large")
        self.assertRegex(repo_level.fingerprint, r"^[0-9a-f]{16}$")

    def test_sort_key_is_severity_then_rule_file_line_message(self) -> None:
        error = Finding(rule="SP001", message="z", file="b.py", line=2)
        warning = Finding(rule="TST001", message="a", file="a.py")
        info = Finding(rule="DOC003", message="b")
        ordered = sorted([info, warning, error], key=Finding.sort_key)
        self.assertEqual([item.severity for item in ordered], ["error", "warning", "info"])
        first = Finding(rule="DOC001", message="m", file="a.md", line=9)
        second = Finding(rule="DOC001", message="m", file="b.md", line=1)
        self.assertLess(first.sort_key(), second.sort_key())

    def test_suppressed_finding_dict(self) -> None:
        finding = Finding(rule="DOC003", message="undocumented", file="a.py", line=2)
        suppressed = SuppressedFinding(finding=finding, source="config", reason="legacy")
        self.assertEqual(
            suppressed.to_dict(),
            {"finding": finding.to_dict(), "source": "config", "reason": "legacy"},
        )

    def test_scoring_and_grades(self) -> None:
        self.assertEqual(score_findings([]), 100)
        self.assertEqual(FORMAT_CHOICES, ("text", "json", "markdown", "sarif", "html", "junit"))
        self.assertEqual(JSON_SCHEMA_VERSION, 2)
        self.assertEqual(EVIDENCE_SCHEMA_VERSION, 1)
        self.assertEqual([grade_for(value) for value in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)],
                         ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"])


class ReportModelTests(unittest.TestCase):
    def _report(self, findings: list[Finding], fail_on: str = "error") -> Report:
        changes = _changes()
        return Report(
            repository="demo",
            mode=changes.mode,
            label=changes.label,
            changes=changes,
            findings=findings,
            fail_on=fail_on,
            profile="default",
        )

    def test_counts_score_and_threshold_helpers(self) -> None:
        error = Finding(rule="SP001", message="e", file="a.py", line=1)
        warning = Finding(rule="TST001", message="w", file="b.py")
        info = Finding(rule="DOC003", message="i")
        report = self._report([error, warning, info], fail_on="warning")
        self.assertEqual((report.errors, report.warnings, report.infos), (1, 1, 1))
        self.assertEqual(report.score, 79)
        self.assertEqual(report.grade, "C")
        self.assertTrue(report.failed)
        self.assertEqual(report.result, "fail")
        self.assertTrue(report.failed_for_threshold(error))
        self.assertTrue(report.failed_for_threshold(warning))
        self.assertFalse(report.failed_for_threshold(info))

        never = self._report([error], fail_on="never")
        self.assertFalse(never.failed)
        self.assertEqual(never.result, "pass")
        self.assertFalse(never.failed_for_threshold(error))

        clean = self._report([])
        self.assertFalse(clean.failed)
        self.assertEqual(clean.score, 100)
        self.assertEqual(clean.grade, "A")

    def test_report_to_dict_is_schema_2(self) -> None:
        report = self._report([Finding(rule="DOC003", message="i")])
        payload = report.to_dict()
        self.assertEqual(payload["schema"], 2)
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["tool"], "ctxproof")
        self.assertEqual(payload["summary"]["files"], 3)
        self.assertEqual(payload["summary"]["added"], 3)
        self.assertEqual(payload["summary"]["removed"], 2)
        self.assertEqual(payload["summary"]["profile"], "default")
        self.assertEqual(payload["summary"]["suppressed"], 0)
        self.assertEqual(payload["summary"]["risk_score"], payload["assessment"]["score"])
        self.assertEqual(payload["summary"]["risk_level"], payload["assessment"]["level"])
        self.assertEqual(payload["analysis"], {})
        self.assertEqual(payload["suppressed"], [])
        self.assertEqual(payload["diff"], {"mode": "worktree", "label": "working tree vs HEAD"})


if __name__ == "__main__":
    unittest.main()
