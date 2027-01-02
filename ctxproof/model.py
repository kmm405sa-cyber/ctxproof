"""Core data model shared by the diff parser, rules, scanner and renderers."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from . import __version__
from .catalog import SEVERITY_ORDER, SEVERITY_WEIGHT, get_rule

FAIL_THRESHOLDS: tuple[str, ...] = ("error", "warning", "info", "never")
FORMAT_CHOICES: tuple[str, ...] = ("text", "json", "markdown", "sarif", "html", "junit")
JSON_SCHEMA_VERSION = 2
EVIDENCE_SCHEMA_VERSION = 2


@dataclass(frozen=True)
class Line:
    """A single added or removed line with its line number on that side of the diff."""

    number: int
    text: str


@dataclass
class FileChange:
    """All recorded changes for one file in the diff."""

    path: str
    status: str
    old_path: str | None = None
    added: list[Line] = field(default_factory=list)
    removed: list[Line] = field(default_factory=list)
    binary: bool = False
    similarity: int | None = None

    @property
    def changed_lines(self) -> int:
        """Return the number of added plus removed lines."""

        return len(self.added) + len(self.removed)

    @property
    def is_new(self) -> bool:
        return self.status == "added"

    @property
    def is_deleted(self) -> bool:
        return self.status == "deleted"


@dataclass
class ChangeSet:
    """The complete set of changes examined by a run."""

    files: list[FileChange]
    mode: str
    label: str

    @property
    def files_changed(self) -> int:
        return len(self.files)

    @property
    def added(self) -> int:
        return sum(len(f.added) for f in self.files)

    @property
    def removed(self) -> int:
        return sum(len(f.removed) for f in self.files)

    def paths(self) -> set[str]:
        """Return every path touched by the change (including old rename paths)."""

        result: set[str] = set()
        for change in self.files:
            result.add(change.path)
            if change.old_path:
                result.add(change.old_path)
        return result

    def added_lines_by_path(self) -> dict[str, set[int]]:
        """Map every changed path to the line numbers added in the new file."""

        return {change.path: {line.number for line in change.added} for change in self.files}


@dataclass(frozen=True)
class Finding:
    """A single rule violation."""

    rule: str
    message: str
    file: str | None = None
    line: int | None = None

    def __post_init__(self) -> None:
        if self.file == "":
            object.__setattr__(self, "file", None)
        if self.line is not None and self.line < 1:
            object.__setattr__(self, "line", None)

    @property
    def definition(self):
        return get_rule(self.rule)

    @property
    def severity(self) -> str:
        return self.definition.severity

    @property
    def category(self) -> str:
        return self.definition.category

    @property
    def title(self) -> str:
        return self.definition.title

    @property
    def fix(self) -> str:
        return self.definition.fix

    @property
    def confidence(self) -> str:
        return self.definition.confidence

    @property
    def fingerprint(self) -> str:
        """Stable 16-hex fingerprint based on rule, file and message (not line)."""

        payload = f"{self.rule}\0{self.file or ''}\0{self.message}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]

    def sort_key(self) -> tuple[int, str, str, int, str]:
        return (
            -SEVERITY_ORDER[self.severity],
            self.rule,
            self.file or "",
            self.line or 0,
            self.message,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "fix": self.fix,
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class SuppressedFinding:
    """A finding hidden by a config suppression or a baseline entry."""

    finding: Finding
    source: str  # "config" | "baseline"
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "finding": self.finding.to_dict(),
            "source": self.source,
            "reason": self.reason,
        }


def score_findings(findings: list[Finding]) -> int:
    """Return a deterministic 0-100 score: 100 minus weighted findings, floored at 0."""

    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return max(0, 100 - penalty)


def grade_for(score: int) -> str:
    """Map a numeric score to a letter grade."""

    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


@dataclass
class Report:
    """The full result of a run, consumed by every renderer."""

    repository: str
    mode: str
    label: str
    changes: ChangeSet
    findings: list[Finding]
    fail_on: str = "error"
    profile: str = "default"
    suppressed: list[SuppressedFinding] = field(default_factory=list)
    analysis: dict[str, object] = field(default_factory=dict)

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def infos(self) -> int:
        return sum(1 for f in self.findings if f.severity == "info")

    @property
    def score(self) -> int:
        return score_findings(self.findings)

    @property
    def grade(self) -> str:
        return grade_for(self.score)

    @property
    def policy_failed(self) -> bool:
        policy_info = self.analysis.get("policy") if isinstance(self.analysis, dict) else None
        return bool(
            isinstance(policy_info, dict)
            and policy_info.get("external_policy_applied")
            and not policy_info.get("passed", True)
        )

    @property
    def failed(self) -> bool:
        """Return True when findings meet or exceed fail threshold or an active policy failed."""

        if self.policy_failed:
            return True
        if self.fail_on == "never":
            return False
        threshold = SEVERITY_ORDER[self.fail_on]
        return any(SEVERITY_ORDER[f.severity] >= threshold for f in self.findings)

    def failed_for_threshold(self, finding: Finding) -> bool:
        """Return True when one finding alone meets the configured fail threshold."""

        if self.fail_on == "never":
            return False
        return SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[self.fail_on]

    @property
    def result(self) -> str:
        return "fail" if self.failed else "pass"

    def assessment(self) -> dict[str, object]:
        from .assessment import assess_report

        return assess_report(self)

    def to_dict(self) -> dict[str, object]:
        assessment = self.assessment()
        return {
            "tool": "ctxproof",
            "version": __version__,
            "schema": JSON_SCHEMA_VERSION,
            "repository": self.repository,
            "diff": {"mode": self.mode, "label": self.label},
            "summary": {
                "files": self.changes.files_changed,
                "added": self.changes.added,
                "removed": self.changes.removed,
                "errors": self.errors,
                "warnings": self.warnings,
                "infos": self.infos,
                "score": self.score,
                "grade": self.grade,
                "fail_on": self.fail_on,
                "result": self.result,
                "profile": self.profile,
                "suppressed": len(self.suppressed),
                "risk_score": assessment["score"],
                "risk_level": assessment["level"],
            },
            "assessment": assessment,
            "analysis": self.analysis,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": [s.to_dict() for s in self.suppressed],
        }
