"""Output renderers: human text, JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import json
from urllib.parse import quote

from . import __version__
from .catalog import RULES, SEVERITY_LABEL
from .model import Report

_SGR: dict[str, str] = {
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "red": "\x1b[31m",
    "green": "\x1b[32m",
    "yellow": "\x1b[33m",
    "blue": "\x1b[34m",
    "magenta": "\x1b[35m",
    "cyan": "\x1b[36m",
    "gray": "\x1b[90m",
    "bright_red": "\x1b[91m",
    "bright_green": "\x1b[92m",
    "bright_yellow": "\x1b[93m",
    "bright_blue": "\x1b[94m",
    "bright_magenta": "\x1b[95m",
    "bright_cyan": "\x1b[96m",
    "bright_white": "\x1b[97m",
}

_SEVERITY_STYLE: dict[str, tuple[str, ...]] = {
    "error": ("bright_red", "bold"),
    "warning": ("bright_yellow", "bold"),
    "info": ("bright_cyan", "bold"),
}

_GRADE_STYLE: dict[str, str] = {
    "A": "bright_green",
    "B": "green",
    "C": "yellow",
    "D": "bright_yellow",
    "F": "bright_red",
}

_SARIF_LEVEL: dict[str, str] = {"error": "error", "warning": "warning", "info": "note"}
_INFORMATION_URI = "https://github.com/kmm405sa-cyber/ctxproof"


def _style(text: str, *codes: str, color: bool) -> str:
    if not color or not codes:
        return text
    prefix = "".join(_SGR[code] for code in codes)
    return f"{prefix}{text}{_SGR['reset']}"


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    if count == 1:
        return f"1 {singular}"
    return f"{count} {plural or singular + 's'}"


def _summary_counts(report: Report) -> str:
    return (
        f"{_plural(report.errors, 'error')} \u00b7 "
        f"{_plural(report.warnings, 'warning')} \u00b7 {report.infos} info"
    )


def render_text(report: Report, color: bool = False) -> str:
    """Render a terminal-friendly report, optionally with ANSI styling."""

    lines: list[str] = []
    title = _style("ctxproof", "bold", "bright_cyan", color=color)
    version = _style(f"v{__version__}", "dim", color=color)
    separator = _style("\u00b7", "dim", color=color)
    tagline = _style("offline context verification", "dim", color=color)
    lines.append(f"{title} {version} {separator} {tagline}")
    lines.append("")

    def meta(label: str, value: str, *, value_style: tuple[str, ...] = ()) -> None:
        label_text = _style(label.ljust(11), "dim", color=color)
        value_text = _style(value, *value_style, color=color) if value_style else value
        lines.append(f"  {label_text}{value_text}")

    meta("Repository", report.repository)
    meta("Diff", report.label)
    changes_value = (
        f"{_plural(report.changes.files_changed, 'file')}, "
        f"+{report.changes.added} -{report.changes.removed}"
    )
    meta("Changes", changes_value)
    lines.append("")

    if not report.findings:
        lines.append(
            "  "
            + _style("No findings.", "bright_green", "bold", color=color)
            + " This change passes every enabled rule."
        )
        lines.append("")
    else:
        locations = []
        for finding in report.findings:
            if finding.file:
                location = f"{finding.file}:{finding.line}" if finding.line else finding.file
            else:
                location = "repository"
            locations.append(location)
        location_width = min(max(len(loc) for loc in locations), 42)

        for finding, location in zip(report.findings, locations):
            label = SEVERITY_LABEL[finding.severity]
            badge = _style(label.ljust(5), *_SEVERITY_STYLE[finding.severity], color=color)
            rule_id = _style(finding.rule.ljust(6), "dim", color=color)
            heading = _style(finding.title, "bold", color=color)
            lines.append(f"  {badge}  {rule_id}  {heading}")

            location_text = _style(location, "cyan", color=color)
            gap = " " * (location_width - len(location) + 2) if len(location) <= location_width else "  "
            lines.append(f"    {location_text}{gap}{finding.message}")
            fix_label = _style("fix", "dim", color=color)
            lines.append(f"    {fix_label}  {_style(finding.fix, 'gray', color=color)}")
            lines.append("")

    footer_rule = _style("\u2500" * 68, "dim", color=color)
    lines.append(f"  {footer_rule}")
    lines.append(f"  {_style('Summary', 'bold', color=color)}  {_summary_counts(report)}")

    grade = report.grade
    score_text = f"{report.score}/100 ({grade})"
    score_colored = _style(score_text, _GRADE_STYLE[grade], "bold", color=color)
    result_label = "PASS" if not report.failed else "FAIL"
    result_color = "bright_green" if not report.failed else "bright_red"
    result_text = _style(result_label, result_color, "bold", color=color)
    threshold = _style(f"(fail-on: {report.fail_on})", "dim", color=color)
    lines.append(
        f"  {_style('Score', 'bold', color=color)}    {score_colored}   "
        f"{_style('Result', 'bold', color=color)}  {result_text} {threshold}"
    )
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    """Render the stable machine-readable JSON document."""

    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def _md_escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Report) -> str:
    """Render a Markdown report suitable for PR comments and job summaries."""

    result_label = "FAIL" if report.failed else "PASS"
    lines = [
        "# ctxproof report",
        "",
        f"**Result:** `{result_label}` \u00b7 **Score:** `{report.score}/100 ({report.grade})` "
        f"\u00b7 **Fail threshold:** `{report.fail_on}`",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Repository | `{_md_escape_cell(report.repository)}` |",
        f"| Diff | {_md_escape_cell(report.label)} |",
        f"| Files changed | {report.changes.files_changed} |",
        f"| Lines changed | +{report.changes.added} / -{report.changes.removed} |",
        f"| Findings | {_summary_counts(report)} |",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("No findings. Every enabled rule passed.")
        lines.append("")
        return "\n".join(lines)

    for index, finding in enumerate(report.findings, start=1):
        if finding.file:
            location = f"`{finding.file}:{finding.line}`" if finding.line else f"`{finding.file}`"
        else:
            location = "repository"
        lines.extend(
            [
                f"### {index}. {finding.title} (`{finding.rule}`)",
                "",
                f"- **Severity:** `{finding.severity}`",
                f"- **Category:** {finding.definition.category_title}",
                f"- **Location:** {location}",
                f"- **Detail:** {_md_escape_cell(finding.message)}",
                f"- **Fix:** {_md_escape_cell(finding.fix)}",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def _sarif_rules() -> tuple[list[dict], dict[str, int]]:
    ordered = sorted(RULES.values(), key=lambda rule: rule.id)
    index: dict[str, int] = {}
    descriptors: list[dict] = []
    for position, rule in enumerate(ordered):
        index[rule.id] = position
        descriptors.append(
            {
                "id": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.summary},
                "help": {
                    "text": f"{rule.summary}\n\nFix: {rule.fix}",
                    "markdown": f"**{rule.title}**\n\n{rule.summary}\n\n**Fix:** {rule.fix}",
                },
                "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
                "properties": {"category": rule.category, "severity": rule.severity},
            }
        )
    return descriptors, index


def render_sarif(report: Report) -> str:
    """Render a SARIF 2.1.0 log for code-scanning and CI dashboards."""

    rule_descriptors, rule_index = _sarif_rules()
    results: list[dict] = []
    for finding in report.findings:
        result: dict = {
            "ruleId": finding.rule,
            "ruleIndex": rule_index[finding.rule],
            "level": _SARIF_LEVEL[finding.severity],
            "message": {"text": finding.message},
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
                "fix": finding.fix,
            },
        }
        if finding.file is not None:
            physical: dict = {
                "artifactLocation": {"uri": quote(finding.file, safe="/")},
            }
            if finding.line is not None and finding.line >= 1:
                physical["region"] = {"startLine": finding.line}
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    run = {
        "tool": {
            "driver": {
                "name": "ctxproof",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": _INFORMATION_URI,
                "rules": rule_descriptors,
            }
        },
        "results": results,
        "properties": {
            "repository": report.repository,
            "diffMode": report.mode,
            "diffLabel": report.label,
            "score": report.score,
            "grade": report.grade,
            "failOn": report.fail_on,
            "result": report.result,
        },
    }
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def render(report: Report, fmt: str = "text", *, color: bool = False) -> str:
    """Render ``report`` in the requested format."""

    if fmt == "text":
        return render_text(report, color=color)
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "sarif":
        return render_sarif(report)
    raise ValueError(f"unknown format: {fmt}")
