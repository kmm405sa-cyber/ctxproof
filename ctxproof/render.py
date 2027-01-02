"""Output renderers: text, JSON, Markdown, SARIF 2.1.0, HTML and JUnit XML."""

from __future__ import annotations

import html
import json
import unicodedata
import xml.etree.ElementTree as ET
from urllib.parse import quote

from . import __version__
from .assessment import DIMENSION_TITLES, describe_assessment
from .catalog import RULES, SEVERITY_LABEL
from .model import Report
from .textsafe import clean_inline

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

_RISK_STYLE: dict[str, str] = {
    "low": "bright_green",
    "moderate": "yellow",
    "high": "bright_yellow",
    "critical": "bright_red",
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


def _display_location(finding) -> str:
    if finding.file:
        location = clean_inline(finding.file)
        if finding.line:
            location = f"{location}:{finding.line}"
        return location
    return "repository"


# --------------------------------------------------------------------------- text


def render_text(
    report: Report,
    color: bool = False,
    *,
    quiet: bool = False,
    verbose: bool = False,
) -> str:
    """Render a terminal-friendly report, optionally with ANSI styling."""

    lines: list[str] = []
    title = _style("ctxproof", "bold", "bright_cyan", color=color)
    version = _style(f"v{__version__}", "dim", color=color)
    separator = _style("\u00b7", "dim", color=color)
    tagline = _style("independent verification", "dim", color=color)
    lines.append(f"{title} {version} {separator} {tagline}")
    lines.append("")

    def meta(label: str, value: str, *, value_style: tuple[str, ...] = ()) -> None:
        label_text = _style(label.ljust(11), "dim", color=color)
        value_text = _style(value, *value_style, color=color) if value_style else value
        lines.append(f"  {label_text}{value_text}")

    meta("Repository", clean_inline(report.repository))
    meta("Diff", clean_inline(report.label))
    changes_value = (
        f"{_plural(report.changes.files_changed, 'file')}, "
        f"+{report.changes.added} -{report.changes.removed}"
    )
    meta("Changes", changes_value)
    if report.profile != "default":
        meta("Profile", clean_inline(report.profile))
    coverage = report.analysis.get("coverage") if isinstance(report.analysis, dict) else None
    if isinstance(coverage, dict) and coverage.get("coverage_complete") is False:
        meta("Coverage", "INCOMPLETE (resource budget limit reached)", value_style=("bright_yellow", "bold"))
    lines.append("")

    if not quiet:
        if not report.findings:
            lines.append(
                "  "
                + _style("No findings.", "bright_green", "bold", color=color)
                + " This change passes every enabled rule."
            )
            lines.append("")
        else:
            locations = [_display_location(finding) for finding in report.findings]
            location_width = min(max(len(loc) for loc in locations), 42)

            for finding, location in zip(report.findings, locations):
                label = SEVERITY_LABEL[finding.severity]
                badge = _style(label.ljust(5), *_SEVERITY_STYLE[finding.severity], color=color)
                rule_id = _style(finding.rule.ljust(6), "dim", color=color)
                heading = _style(clean_inline(finding.title), "bold", color=color)
                lines.append(f"  {badge}  {rule_id}  {heading}")

                location_text = _style(location, "cyan", color=color)
                gap = " " * (location_width - len(location) + 2) if len(location) <= location_width else "  "
                lines.append(f"    {location_text}{gap}{clean_inline(finding.message)}")
                fix_label = _style("fix", "dim", color=color)
                lines.append(
                    f"    {fix_label}  {_style(clean_inline(finding.fix), 'gray', color=color)}"
                )
                if verbose:
                    detail_meta = (
                        f"confidence={finding.confidence} category={finding.category} "
                        f"fingerprint={finding.fingerprint}"
                    )
                    lines.append(f"    {_style(detail_meta, 'dim', color=color)}")
                lines.append("")

    rules_failed = report.analysis.get("rules_failed") if isinstance(report.analysis, dict) else None
    if isinstance(rules_failed, list) and rules_failed:
        lines.append(f"  {_style('Rule failures', 'bright_yellow', 'bold', color=color)}")
        for item in rules_failed:
            if isinstance(item, dict):
                lines.append(f"    - {clean_inline(item.get('rule'))}: {clean_inline(item.get('error'))}")
        lines.append("")

    policy_info = report.analysis.get("policy") if isinstance(report.analysis, dict) else None
    policy_failed = (
        isinstance(policy_info, dict)
        and policy_info.get("external_policy_applied")
        and not policy_info.get("passed", True)
    )
    if policy_failed and isinstance(policy_info, dict):
        lines.append(f"  {_style('Policy violations', 'bright_red', 'bold', color=color)}")
        for viol in policy_info.get("violations", []):
            if isinstance(viol, dict):
                lines.append(
                    f"    - [{clean_inline(viol.get('code'))}] {clean_inline(viol.get('message'))}"
                )
        lines.append("")

    footer_rule = _style("\u2500" * 68, "dim", color=color)
    lines.append(f"  {footer_rule}")
    lines.append(f"  {_style('Summary', 'bold', color=color)}  {_summary_counts(report)}")
    if report.suppressed:
        config_count = sum(1 for item in report.suppressed if item.source == "config")
        baseline_count = len(report.suppressed) - config_count
        lines.append(
            f"  {_style('Suppressed', 'bold', color=color)}  "
            f"{_plural(len(report.suppressed), 'finding')} "
            f"(config {config_count}, baseline {baseline_count})"
        )

    assessment = report.assessment()
    risk_level = str(assessment["level"])
    risk_text = _style(risk_level, _RISK_STYLE[risk_level], "bold", color=color)
    risk_line = f"{risk_text} {assessment['score']}/100 \u2014 {describe_assessment(assessment)}"
    lines.append(f"  {_style('Risk', 'bold', color=color)}     {risk_line}")

    grade = report.grade
    score_text = f"{report.score}/100 ({grade})"
    score_colored = _style(score_text, _GRADE_STYLE[grade], "bold", color=color)
    overall_failed = report.failed or bool(policy_failed)
    result_label = "PASS" if not overall_failed else "FAIL"
    result_color = "bright_green" if not overall_failed else "bright_red"
    result_text = _style(result_label, result_color, "bold", color=color)
    threshold = _style(f"(fail-on: {report.fail_on})", "dim", color=color)
    lines.append(
        f"  {_style('Score', 'bold', color=color)}    {score_colored}   "
        f"{_style('Result', 'bold', color=color)}  {result_text} {threshold}"
    )
    if verbose and isinstance(coverage, dict):
        lines.append(
            f"  {_style('Coverage', 'dim', color=color)} "
            f"complete={coverage.get('coverage_complete', True)} "
            f"events={len(coverage.get('limit_events', []))}"
        )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- JSON


def render_json(report: Report) -> str:
    """Render the stable machine-readable JSON document (schema 2)."""

    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


# ----------------------------------------------------------------------- Markdown


def _md_text(text: object) -> str:
    """Escape untrusted text for inline Markdown prose and table cells."""

    cleaned = clean_inline(text)
    return (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
    )


def _md_code(text: object) -> str:
    """Wrap untrusted text in a safe Markdown code span."""

    cleaned = clean_inline(text).replace("<", "&lt;").replace(">", "&gt;")
    longest = 0
    current = 0
    for ch in cleaned:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    fence = "`" * (longest + 1)
    if cleaned.startswith("`") or cleaned.endswith("`") or cleaned.startswith(" ") or cleaned.endswith(" "):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _md_table_code(text: object) -> str:
    """Wrap untrusted text in a Markdown code span safe inside GFM table cells."""

    return _md_code(text).replace("|", "\\|")


def _normalized_limitations(analysis: object) -> list[str]:
    if not isinstance(analysis, dict):
        return []
    raw = analysis.get("verification_limitations")
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    if isinstance(raw, str) and raw.strip():
        return [raw]
    return []


def _capability_summary_items(
    caps: dict[str, object],
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str]]]:
    summary_items: list[tuple[str, str]] = []
    if "tree_sitter_available" in caps:
        ts_label = "available" if caps.get("tree_sitter_available") else "not installed"
        summary_items.append(("Optional tree-sitter", ts_label))
    if isinstance(caps.get("supported_parsers"), int):
        summary_items.append(("Registered parsers", str(caps["supported_parsers"])))
    elif isinstance(caps.get("parsers"), list):
        summary_items.append(("Registered parsers", str(len(caps["parsers"]))))

    changed_by_level = caps.get("changed_by_level")
    if isinstance(changed_by_level, dict) and changed_by_level:
        summary_items.append(
            (
                "Changed files by level",
                ", ".join(
                    f"{clean_inline(k)}: {clean_inline(v)}"
                    for k, v in sorted(changed_by_level.items())
                ),
            )
        )

    file_rows: list[tuple[str, str, str, str]] = []
    changed_files = caps.get("changed_files")
    if isinstance(changed_files, list):
        for item in changed_files:
            if not isinstance(item, dict):
                continue
            lang_name = (
                item.get("registered_language")
                or item.get("detected_language")
                or "unknown"
            )
            file_rows.append(
                (
                    str(item.get("path", "")),
                    str(lang_name),
                    str(item.get("capability_level", "unknown")),
                    str(item.get("parser_backend", "none")),
                )
            )

    if not summary_items and not file_rows:
        for key, value in sorted(caps.items()):
            summary_items.append((str(key), str(value)))

    return summary_items, file_rows


def render_markdown(report: Report) -> str:
    """Render a Markdown report suitable for PR comments and job summaries."""

    policy_info = report.analysis.get("policy") if isinstance(report.analysis, dict) else None
    policy_failed = (
        isinstance(policy_info, dict)
        and policy_info.get("external_policy_applied")
        and not policy_info.get("passed", True)
    )
    result_label = "FAIL" if (report.failed or policy_failed) else "PASS"
    assessment = report.assessment()
    lines = [
        "# ctxproof report",
        "",
        f"**Result:** `{result_label}` \u00b7 **Score:** `{report.score}/100 ({report.grade})` "
        f"\u00b7 **Risk:** `{assessment['level']}` ({assessment['score']}/100) "
        f"\u00b7 **Fail threshold:** `{report.fail_on}`",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Repository | {_md_table_code(report.repository)} |",
        f"| Diff | {_md_text(report.label)} |",
        f"| Profile | {_md_table_code(report.profile)} |",
        f"| Files changed | {report.changes.files_changed} |",
        f"| Lines changed | +{report.changes.added} / -{report.changes.removed} |",
        f"| Findings | {_summary_counts(report)} |",
        f"| Suppressed | {len(report.suppressed)} |",
        f"| Risk | {_md_text(describe_assessment(assessment))} |",
    ]
    coverage = report.analysis.get("coverage") if isinstance(report.analysis, dict) else None
    if isinstance(coverage, dict) and coverage.get("coverage_complete") is False:
        lines.append("| Coverage | **incomplete** (resource budget limit reached) |")
    lines.extend(["", "## Findings", ""])
    if not report.findings:
        lines.append("No findings. Every enabled rule passed.")
        lines.append("")
    else:
        for index, finding in enumerate(report.findings, start=1):
            if finding.file:
                raw_location = (
                    f"{clean_inline(finding.file)}:{finding.line}"
                    if finding.line
                    else clean_inline(finding.file)
                )
                location = _md_code(raw_location)
            else:
                location = "repository"
            lines.extend(
                [
                    f"### {index}. {clean_inline(finding.title)} (`{finding.rule}`)",
                    "",
                    f"- **Severity:** `{finding.severity}` \u00b7 **Confidence:** `{finding.confidence}`",
                    f"- **Category:** {finding.definition.category_title}",
                    f"- **Location:** {location}",
                    f"- **Detail:** {_md_text(finding.message)}",
                    f"- **Fix:** {_md_text(finding.fix)}",
                    f"- **Fingerprint:** `{finding.fingerprint}`",
                    "",
                ]
            )

    if report.suppressed:
        lines.extend(
            [
                "## Suppressed findings",
                "",
                "| Rule | Location | Source | Reason | Fingerprint |",
                "|---|---|---|---|---|",
            ]
        )
        for item in report.suppressed:
            finding = item.finding
            lines.append(
                f"| `{finding.rule}` | {_md_table_code(_display_location(finding))} "
                f"| {_md_text(item.source)} | {_md_text(item.reason)} "
                f"| `{finding.fingerprint}` |"
            )
        lines.append("")
    caps = report.analysis.get("analyzer_capabilities") if isinstance(report.analysis, dict) else None
    if isinstance(caps, dict) and caps:
        summary_items, file_rows = _capability_summary_items(caps)
        lines.extend(["## Analyzer capabilities", ""])
        for label, value in summary_items:
            lines.append(f"- **{_md_text(label)}:** {_md_text(value)}")
        if file_rows:
            lines.extend(
                [
                    "",
                    "| File | Language | Capability | Backend |",
                    "|---|---|---|---|",
                ]
            )
            for path_val, lang_name, level_val, backend_val in file_rows:
                lines.append(
                    f"| {_md_table_code(path_val)} | {_md_text(lang_name)} "
                    f"| {_md_table_code(level_val)} | {_md_table_code(backend_val)} |"
                )
        lines.append("")
    limitations = _normalized_limitations(report.analysis)
    if limitations:
        lines.extend(["## Verification limitations", ""])
        for item in limitations:
            lines.append(f"- {_md_text(item)}")
        lines.append("")
    rules_failed = report.analysis.get("rules_failed") if isinstance(report.analysis, dict) else None
    if isinstance(rules_failed, list) and rules_failed:
        lines.extend(["## Rule failures", ""])
        for item in rules_failed:
            if isinstance(item, dict):
                lines.append(f"- `{clean_inline(item.get('rule'))}`: {_md_text(item.get('error'))}")
        lines.append("")
    if policy_failed and isinstance(policy_info, dict):
        lines.extend(["## Policy violations", ""])
        for viol in policy_info.get("violations", []):
            if isinstance(viol, dict):
                lines.append(f"- `{clean_inline(viol.get('code'))}`: {_md_text(viol.get('message'))}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------- SARIF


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
                "properties": {
                    "category": rule.category,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                },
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
            "message": {"text": clean_inline(finding.message)},
            "partialFingerprints": {"ctxproof/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
                "confidence": finding.confidence,
                "fix": finding.fix,
                "fingerprint": finding.fingerprint,
            },
        }
        if finding.file:
            physical: dict = {
                "artifactLocation": {"uri": quote(clean_inline(finding.file), safe="/")},
            }
            if finding.line is not None and finding.line >= 1:
                physical["region"] = {"startLine": finding.line}
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    assessment = report.assessment()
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
            "repository": clean_inline(report.repository),
            "diffMode": report.mode,
            "diffLabel": clean_inline(report.label),
            "score": report.score,
            "grade": report.grade,
            "failOn": report.fail_on,
            "result": report.result,
            "profile": report.profile,
            "riskLevel": assessment["level"],
            "riskScore": assessment["score"],
            "suppressed": len(report.suppressed),
        },
    }
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------- HTML

_HTML_CSS = """
:root { color-scheme: light dark; --bg: #f6f8fa; --card: #ffffff; --text: #1f2328;
  --muted: #59636e; --border: #d1d9e0; --ok: #1a7f37; --warn: #9a6700; --high: #bf5700; --err: #cf222e;
  --accent: #0969da; --chip: #eef2f6; }
@media (prefers-color-scheme: dark) { :root { --bg: #0d1117; --card: #161b22; --text: #e6edf3;
  --muted: #8b949e; --border: #30363d; --ok: #3fb950; --warn: #d29922; --high: #ffa657; --err: #f85149;
  --accent: #58a6ff; --chip: #21262d; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 28px 20px 48px; }
header { display: flex; flex-wrap: wrap; gap: 14px; align-items: center;
  justify-content: space-between; margin-bottom: 20px; }
.brand { font-size: 22px; font-weight: 700; letter-spacing: -0.01em; }
.brand span { color: var(--accent); }
.sub { color: var(--muted); font-size: 13px; }
.badges { display: flex; gap: 8px; flex-wrap: wrap; }
.badge { border: 1px solid var(--border); border-radius: 999px; padding: 4px 12px;
  font-weight: 600; font-size: 13px; background: var(--card); }
.badge.pass, .badge.low { color: var(--ok); }
.badge.fail, .badge.critical, .badge.error { color: var(--err); }
.badge.high { color: var(--high); }
.badge.warning, .badge.moderate { color: var(--warn); }
.badge.info { color: var(--accent); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; margin-bottom: 12px; }
.card h2 { font-size: 15px; margin: 0 0 10px; }
.meta { display: grid; grid-template-columns: 150px 1fr; gap: 4px 12px; font-size: 14px; }
.meta dt { color: var(--muted); }
.meta dd { margin: 0; overflow-wrap: anywhere; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.finding { border-left: 4px solid var(--border); }
.finding.error { border-left-color: var(--err); }
.finding.warning { border-left-color: var(--warn); }
.finding.info { border-left-color: var(--accent); }
.finding h3 { margin: 0 0 6px; font-size: 15px; }
.finding p { margin: 4px 0; }
.location { color: var(--accent); overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.chip { background: var(--chip); border-radius: 5px; padding: 1px 6px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border);
  overflow-wrap: anywhere; vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
.bar { background: var(--chip); border-radius: 4px; height: 8px; width: 120px; overflow: hidden; }
.bar > span { display: block; height: 100%; background: var(--accent); }
.bar > span.risk-low { background: var(--ok); }
.bar > span.risk-moderate { background: var(--warn); }
.bar > span.risk-high { background: var(--high); }
.bar > span.risk-critical { background: var(--err); }
footer { margin-top: 24px; color: var(--muted); font-size: 12px; }
@media print { body { background: #fff; } .card { break-inside: avoid; } }
""".strip()


def _esc(value: object) -> str:
    return html.escape(clean_inline(value), quote=True)


def _risk_bar(risk: int) -> str:
    width = max(0, min(100, int(risk)))
    if width >= 65:
        tier = "risk-critical"
    elif width >= 35:
        tier = "risk-high"
    elif width >= 10:
        tier = "risk-moderate"
    else:
        tier = "risk-low"
    return f'<div class="bar" aria-label="risk {width} of 100"><span class="{tier}" style="width:{width}%"></span></div>'


def render_html(report: Report) -> str:
    """Render a self-contained, script-free HTML report with all data escaped."""

    assessment = report.assessment()
    risk_level = str(assessment["level"])
    policy_info = report.analysis.get("policy") if isinstance(report.analysis, dict) else None
    policy_failed = (
        isinstance(policy_info, dict)
        and policy_info.get("external_policy_applied")
        and not policy_info.get("passed", True)
    )
    overall_failed = report.failed or bool(policy_failed)
    result_label = "FAIL" if overall_failed else "PASS"
    result_class = "fail" if overall_failed else "pass"
    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>ctxproof report \u2014 {_esc(report.repository)}</title>")
    parts.append(f"<style>{_HTML_CSS}</style>")
    parts.append("</head>")
    parts.append("<body><main>")

    parts.append("<header><div>")
    parts.append('<div class="brand">ctxproof <span>report</span></div>')
    parts.append(
        f'<div class="sub">v{_esc(__version__)} \u00b7 offline verification \u00b7 '
        "trust the evidence, not the agent</div>"
    )
    parts.append("</div><div class=\"badges\">")
    parts.append(f'<span class="badge {result_class}">{result_label}</span>')
    parts.append(
        f'<span class="badge">Score {report.score}/100 ({_esc(report.grade)})</span>'
    )
    parts.append(
        f'<span class="badge {_esc(risk_level)}">Risk {_esc(risk_level)} '
        f"({_esc(assessment['score'])}/100)</span>"
    )
    parts.append("</div></header>")

    parts.append('<section class="card"><h2>Change</h2><dl class="meta">')
    meta_rows = [
        ("Repository", _esc(report.repository)),
        ("Diff", _esc(report.label)),
        ("Profile", _esc(report.profile)),
        ("Fail threshold", _esc(report.fail_on)),
        (
            "Changes",
            f"{report.changes.files_changed} files, +{report.changes.added} / -{report.changes.removed}",
        ),
        ("Findings", _esc(_summary_counts(report))),
        ("Suppressed", str(len(report.suppressed))),
    ]
    for label, value in meta_rows:
        parts.append(f"<dt>{label}</dt><dd>{value}</dd>")
    parts.append("</dl></section>")

    parts.append('<section class="card"><h2>Risk assessment</h2>')
    parts.append(
        f'<p>{_esc(describe_assessment(assessment))} '
        f'<span class="muted">(methodology {_esc(assessment["methodology"])})</span></p>'
    )
    parts.append("<table><thead><tr><th>Dimension</th><th>Risk</th><th>Drivers</th></tr></thead><tbody>")
    drivers_by_dimension = {
        str(driver["dimension"]): driver for driver in assessment.get("drivers", [])  # type: ignore[union-attr]
    }
    for dimension, risk in assessment["dimensions"].items():  # type: ignore[union-attr]
        driver = drivers_by_dimension.get(dimension)
        if driver:
            breakdown = driver["breakdown"]
            detail = ", ".join(
                f"{breakdown[s]} {s}" + ("s" if breakdown[s] != 1 else "")
                for s in ("error", "warning", "info")
                if breakdown.get(s)
            )
        else:
            detail = '<span class="muted">none</span>'
        title = DIMENSION_TITLES.get(dimension, dimension)
        parts.append(
            f"<tr><td>{_esc(title)}</td><td>{_risk_bar(int(risk))} "
            f'<span class="mono">{int(risk)}/100</span></td><td>{_esc(detail) if driver else detail}</td></tr>'
        )
    parts.append("</tbody></table></section>")

    parts.append('<section><h2>Findings</h2>')
    if not report.findings:
        parts.append('<div class="card"><p><strong>No findings.</strong> Every enabled rule passed.</p></div>')
    else:
        for finding in report.findings:
            parts.append(f'<article class="card finding {_esc(finding.severity)}">')
            parts.append(
                f'<h3><span class="badge {_esc(finding.severity)}">'
                f"{_esc(SEVERITY_LABEL[finding.severity])}</span> "
                f'<code>{_esc(finding.rule)}</code> {_esc(finding.title)}</h3>'
            )
            parts.append(
                f'<p class="location mono">{_esc(_display_location(finding))}</p>'
            )
            parts.append(f"<p>{_esc(finding.message)}</p>")
            parts.append(
                f'<p class="muted">Confidence: {_esc(finding.confidence)} \u00b7 '
                f'Category: {_esc(finding.definition.category_title)} \u00b7 '
                f'Fingerprint: <code>{_esc(finding.fingerprint)}</code></p>'
            )
            parts.append(f'<p><strong>Fix:</strong> {_esc(finding.fix)}</p>')
            parts.append("</article>")
    parts.append("</section>")

    if report.suppressed:
        parts.append('<section class="card"><h2>Suppressed findings</h2>')
        parts.append(
            "<table><thead><tr><th>Rule</th><th>Location</th><th>Source</th>"
            "<th>Reason</th><th>Fingerprint</th></tr></thead><tbody>"
        )
        for item in report.suppressed:
            finding = item.finding
            parts.append(
                f"<tr><td><code>{_esc(finding.rule)}</code></td>"
                f"<td>{_esc(_display_location(finding))}</td>"
                f"<td>{_esc(item.source)}</td><td>{_esc(item.reason)}</td>"
                f"<td><code>{_esc(finding.fingerprint)}</code></td></tr>"
            )
        parts.append("</tbody></table></section>")

    languages = report.analysis.get("languages") if report.analysis else None
    rules_enabled = report.analysis.get("rules_enabled") if report.analysis else None
    coverage = report.analysis.get("coverage") if isinstance(report.analysis, dict) else None
    rules_failed = report.analysis.get("rules_failed") if isinstance(report.analysis, dict) else None
    if languages or rules_enabled or (isinstance(coverage, dict) and coverage.get("coverage_complete") is False) or rules_failed:
        parts.append('<section class="card"><h2>Analysis coverage</h2>')
        if isinstance(coverage, dict) and coverage.get("coverage_complete") is False:
            parts.append('<p><span class="badge high">Coverage incomplete</span> Resource budget limits were reached during scanning.</p>')
        if languages:
            parts.append(
                "<table><thead><tr><th>Language</th><th>Files in change</th>"
                "<th>Analysis level</th></tr></thead><tbody>"
            )
            for entry in languages:  # type: ignore[union-attr]
                parts.append(
                    f"<tr><td>{_esc(entry['language'])}</td><td>{_esc(entry['files'])}</td>"
                    f"<td><code>{_esc(entry['level'])}</code></td></tr>"
                )
            parts.append("</tbody></table>")
        if rules_enabled:
            parts.append(
                f'<p class="muted">{len(rules_enabled)} rules enabled \u00b7 '  # type: ignore[arg-type]
                "findings are deterministic evidence, not proof of safety.</p>"
            )
        if isinstance(rules_failed, list) and rules_failed:
            parts.append("<p><strong>Failed rules:</strong></p><ul>")
            for rf in rules_failed:
                if isinstance(rf, dict):
                    parts.append(f"<li><code>{_esc(rf.get('rule'))}</code>: {_esc(rf.get('error'))}</li>")
            parts.append("</ul>")
        parts.append("</section>")

    caps = report.analysis.get("analyzer_capabilities") if isinstance(report.analysis, dict) else None
    if isinstance(caps, dict) and caps:
        summary_items, file_rows = _capability_summary_items(caps)
        parts.append('<section class="card"><h2>Analyzer capabilities</h2>')
        if summary_items:
            summary_html = " \u00b7 ".join(
                f"<strong>{_esc(label)}:</strong> {_esc(value)}"
                for label, value in summary_items
            )
            parts.append(f'<p class="muted">{summary_html}</p>')
        if file_rows:
            parts.append(
                "<table><thead><tr><th>File</th><th>Language</th>"
                "<th>Capability</th><th>Backend</th></tr></thead><tbody>"
            )
            for path_val, lang_name, level_val, backend_val in file_rows:
                parts.append(
                    f"<tr><td><code>{_esc(path_val)}</code></td>"
                    f"<td>{_esc(lang_name)}</td>"
                    f"<td><code>{_esc(level_val)}</code></td>"
                    f"<td><code>{_esc(backend_val)}</code></td></tr>"
                )
            parts.append("</tbody></table>")
        parts.append("</section>")

    limitations = _normalized_limitations(report.analysis)
    if limitations:
        parts.append('<section class="card"><h2>Verification limitations</h2><ul>')
        for item in limitations:
            parts.append(f"<li>{_esc(item)}</li>")
        parts.append("</ul></section>")

    if policy_failed and isinstance(policy_info, dict):
        parts.append('<section class="card finding error"><h2>Policy violations</h2><ul>')
        for viol in policy_info.get("violations", []):
            if isinstance(viol, dict):
                parts.append(f"<li><code>{_esc(viol.get('code'))}</code>: {_esc(viol.get('message'))}</li>")
        parts.append("</ul></section>")

    parts.append(
        '<footer>Generated offline by ctxproof. No scripts, no external resources, '
        "no timestamps. This report describes repository state at scan time.</footer>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"


# --------------------------------------------------------------------------- JUnit

_XML_INVALID = frozenset("\ufffe\uffff")


def _xml_safe(value: object) -> str:
    cleaned = clean_inline(value)
    out: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if code in (0x9, 0xA, 0xD):
            out.append(" ")
        elif 0x20 <= code <= 0xD7FF or 0xE000 <= code <= 0xFFFD or 0x10000 <= code <= 0x10FFFF:
            if ch not in _XML_INVALID:
                out.append(ch)
    return "".join(out)


def render_junit(report: Report) -> str:
    """Render JUnit XML; findings at or above the fail threshold become failures."""

    assessment = report.assessment()
    suite = ET.Element("testsuite")
    suite.set("name", "ctxproof")
    tests = len(report.findings) if report.findings else 1
    failures = sum(1 for f in report.findings if report.failed_for_threshold(f))
    suite.set("tests", str(tests))
    suite.set("failures", str(failures))
    suite.set("errors", "0")
    suite.set("skipped", "0")

    properties = ET.SubElement(suite, "properties")
    property_values = [
        ("repository", report.repository),
        ("diff_mode", report.mode),
        ("diff_label", report.label),
        ("profile", report.profile),
        ("score", str(report.score)),
        ("grade", report.grade),
        ("fail_on", report.fail_on),
        ("result", report.result),
        ("risk_level", str(assessment["level"])),
        ("risk_score", str(assessment["score"])),
        ("suppressed", str(len(report.suppressed))),
    ]
    for name, value in property_values:
        prop = ET.SubElement(properties, "property")
        prop.set("name", name)
        prop.set("value", _xml_safe(value))

    if not report.findings:
        case = ET.SubElement(suite, "testcase")
        case.set("classname", "ctxproof")
        case.set("name", "no findings")
        ET.SubElement(case, "system-out").text = _xml_safe(
            f"No findings. Score {report.score}/100 ({report.grade}). Risk {assessment['level']}."
        )
    else:
        for finding in report.findings:
            case = ET.SubElement(suite, "testcase")
            case.set("classname", _xml_safe(f"ctxproof.{finding.category}"))
            case.set("name", _xml_safe(f"{finding.rule} {finding.title}"))
            if finding.file:
                case.set("file", _xml_safe(finding.file))
            if finding.line is not None:
                case.set("line", str(finding.line))
            detail = (
                f"{_display_location(finding)}: {finding.message}\n"
                f"Severity: {finding.severity} | Confidence: {finding.confidence} | "
                f"Fingerprint: {finding.fingerprint}\nFix: {finding.fix}"
            )
            if report.failed_for_threshold(finding):
                failure = ET.SubElement(case, "failure")
                failure.set("type", _xml_safe(finding.severity))
                failure.set("message", _xml_safe(finding.message))
                failure.text = _xml_safe(detail)
            else:
                ET.SubElement(case, "system-out").text = _xml_safe(detail)

    root = ET.Element("testsuites")
    root.append(suite)
    ET.indent(root, space="  ")
    body = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + body + "\n"


# ------------------------------------------------------- GitHub annotations

_GITHUB_LEVEL: dict[str, str] = {"error": "error", "warning": "warning", "info": "notice"}


def _gh_clean(value: object) -> str:
    """Sanitize untrusted text for GitHub workflow commands while preserving CR/LF for escaping."""

    if value is None:
        return ""
    text = str(value)
    out: list[str] = []
    for ch in text:
        if ch in ("\r", "\n"):
            out.append(ch)
            continue
        category = unicodedata.category(ch)
        if ch in ("\t", "\v", "\f") or category in ("Zl", "Zp"):
            out.append(" ")
            continue
        if category in ("Cc", "Cf", "Cs"):
            continue
        out.append(ch)
    return "".join(out).strip(" ")


def _gh_escape_data(value: object) -> str:
    """Escape GitHub Actions workflow command data (% -> %25, CR -> %0D, LF -> %0A)."""

    return (
        _gh_clean(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _gh_escape_property(value: object) -> str:
    """Escape GitHub Actions workflow command property values (% -> %25, CR/LF, : -> %3A, , -> %2C)."""

    return _gh_escape_data(value).replace(":", "%3A").replace(",", "%2C")


def render_github_annotations(report: Report) -> str:
    """Render GitHub Actions workflow commands (::error, ::warning, ::notice)."""

    lines: list[str] = []
    for finding in report.findings:
        level = _GITHUB_LEVEL.get(finding.severity, "notice")
        props: list[str] = []
        if finding.file:
            props.append(f"file={_gh_escape_property(finding.file)}")
        if finding.line is not None and finding.line >= 1:
            props.append(f"line={finding.line}")
        title = f"{finding.rule}: {finding.title}"
        props.append(f"title={_gh_escape_property(title)}")
        body = _gh_escape_data(f"{finding.message} (Fix: {finding.fix})")
        lines.append(f"::{level} {','.join(props)}::{body}")

    rules_failed = report.analysis.get("rules_failed") if isinstance(report.analysis, dict) else None
    if isinstance(rules_failed, list):
        for item in rules_failed:
            if isinstance(item, dict):
                rule_id = item.get("rule") or "ctxproof"
                err = item.get("error") or "rule execution failed"
                title = _gh_escape_property(f"{rule_id}: rule execution failure")
                lines.append(f"::warning title={title}::{_gh_escape_data(err)}")

    policy_info = report.analysis.get("policy") if isinstance(report.analysis, dict) else None
    policy_failed = (
        isinstance(policy_info, dict)
        and policy_info.get("external_policy_applied")
        and not policy_info.get("passed", True)
    )
    if policy_failed and isinstance(policy_info, dict):
        for viol in policy_info.get("violations", []):
            if isinstance(viol, dict):
                code = viol.get("code") or "POLICY"
                msg = viol.get("message") or "policy violation"
                title = _gh_escape_property(f"policy: {code}")
                lines.append(f"::error title={title}::{_gh_escape_data(msg)}")

    if not lines:
        return ""
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------ dispatch


def render(
    report: Report,
    fmt: str = "text",
    *,
    color: bool = False,
    quiet: bool = False,
    verbose: bool = False,
) -> str:
    """Render ``report`` in the requested format."""

    if fmt == "text":
        return render_text(report, color=color, quiet=quiet, verbose=verbose)
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "sarif":
        return render_sarif(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "junit":
        return render_junit(report)
    if fmt == "github":
        return render_github_annotations(report)
    raise ValueError(f"unknown format: {fmt}")
