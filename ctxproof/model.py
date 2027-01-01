"""Core data model shared by the diff parser, rules, scanner and renderers."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import __version__
from .catalog import SEVERITY_ORDER, SEVERITY_WEIGHT, get_rule

FAIL_THRESHOLDS: tuple[str, ...] = ("error", "warning", "info", "never")
FORMAT_CHOICES: tuple[str, ...] = ("text", "json", "markdown", "sarif")
JSON_SCHEMA_VERSION = 1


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


@dataclass(frozen=True)
class Finding:
    """A single rule violation."""

    rule: str
    message: str
    file: str | None = None
    line: int | None = None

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
    def failed(self) -> bool:
        """Return True when findings meet or exceed the configured fail threshold."""

        if self.fail_on == "never":
            return False
        threshold = SEVERITY_ORDER[self.fail_on]
        return any(SEVERITY_ORDER[f.severity] >= threshold for f in self.findings)

    @property
    def result(self) -> str:
        return "fail" if self.failed else "pass"

    def to_dict(self) -> dict[str, object]:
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
            },
            "findings": [f.to_dict() for f in self.findings],
        }
