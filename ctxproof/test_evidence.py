"""Structured test report parsing and execution evidence collection."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from xml.etree import ElementTree as ET

from .budgets import DEFAULT_BUDGET, ResourceLimitError, safe_parse_xml
from .execsec import ExecutionPolicy, ExecutionResult, ExecutionSecurityError, execute_command, redact_secrets
from .paths import posix, repo_path, safe_read_bytes
from .textsafe import clean_inline

_PYTEST_COLLECTED_RE = re.compile(r"\bcollected\s+(\d+)\s+items?\b", re.IGNORECASE)
_PYTEST_COUNT_RE = re.compile(
    r"\b(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b", re.IGNORECASE
)
_UNITTEST_RAN_RE = re.compile(r"^Ran\s+(\d+)\s+tests?\s+in\b", re.MULTILINE)
_UNITTEST_FAIL_DETAILS_RE = re.compile(
    r"(?:failures=(\d+))?(?:[,\s]*errors=(\d+))?(?:[,\s]*skipped=(\d+))?",
    re.IGNORECASE,
)
_TAP_PLAN_RE = re.compile(r"^1\.\.(\d+)\b", re.MULTILINE)
_TAP_CASE_RE = re.compile(r"^(ok|not ok)\b([^\r\n]*)", re.MULTILINE)

_MAX_RECORDED_CASES = 200


def parse_junit_xml_report(
    xml_text: str,
    *,
    max_bytes: int = DEFAULT_BUDGET.max_xml_bytes,
) -> dict[str, object]:
    """Parse JUnit XML safely (rejecting DTD/entities) into normalized test counts."""

    root = safe_parse_xml(xml_text, max_bytes=max_bytes, label="JUnit XML test report")
    suites: list[ET.Element] = []
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
    else:
        raise ResourceLimitError(f"unexpected JUnit root element: <{root.tag}>")

    total = 0
    passed = 0
    failed = 0
    errors = 0
    skipped = 0
    cases: list[dict[str, str]] = []
    seen_cases: dict[str, str] = {}
    duplicates: list[str] = []
    conflicts: list[str] = []
    attribute_mismatch = False

    for suite in suites:
        suite_cases = list(suite.findall("testcase"))
        if suite_cases:
            s_failed = 0
            s_errors = 0
            s_skipped = 0
            for case in suite_cases:
                total += 1
                name = clean_inline(
                    f"{case.get('classname', '')}.{case.get('name', 'unnamed')}".strip(".")
                )
                if case.find("failure") is not None:
                    failed += 1
                    s_failed += 1
                    status = "failed"
                elif case.find("error") is not None:
                    errors += 1
                    s_errors += 1
                    status = "error"
                elif case.find("skipped") is not None:
                    skipped += 1
                    s_skipped += 1
                    status = "skipped"
                else:
                    passed += 1
                    status = "passed"
                if name in seen_cases:
                    if name not in duplicates:
                        duplicates.append(name)
                    if seen_cases[name] != status and name not in conflicts:
                        conflicts.append(name)
                else:
                    seen_cases[name] = status
                if len(cases) < _MAX_RECORDED_CASES:
                    cases.append({"name": name, "status": status})
            decl_tests = suite.get("tests")
            decl_fail = suite.get("failures")
            decl_err = suite.get("errors")
            if decl_tests is not None and decl_tests.isdigit() and int(decl_tests) != len(suite_cases):
                attribute_mismatch = True
            if decl_fail is not None and decl_fail.isdigit() and int(decl_fail) != s_failed:
                attribute_mismatch = True
            if decl_err is not None and decl_err.isdigit() and int(decl_err) != s_errors:
                attribute_mismatch = True
        else:
            # Fallback to testsuite attributes only when no <testcase> elements exist.
            t = int(suite.get("tests", "0") or 0)
            f = int(suite.get("failures", "0") or 0)
            e = int(suite.get("errors", "0") or 0)
            s = int(suite.get("skipped", "0") or 0)
            if f + e + s > t:
                attribute_mismatch = True
            total += max(0, t)
            failed += max(0, f)
            errors += max(0, e)
            skipped += max(0, s)
            passed += max(0, t - f - e - s)

    executed = max(0, total - skipped)
    return {
        "framework": "junit-xml",
        "tests_discovered": total,
        "tests_executed": executed,
        "tests_passed": passed,
        "tests_failed": failed,
        "tests_skipped": skipped,
        "test_errors": errors,
        "test_cases": cases,
        "duplicate_cases": duplicates[:50],
        "conflicting_cases": conflicts[:50],
        "attribute_mismatch": attribute_mismatch,
        "report_source": "structured_file",
    }


def parse_tap_report(text: str) -> dict[str, object] | None:
    """Parse TAP v12/13/14 stdout lines into structured counts if TAP headers exist."""

    plan_match = _TAP_PLAN_RE.search(text)
    case_matches = list(_TAP_CASE_RE.finditer(text))
    if plan_match is None and not case_matches:
        return None

    planned = int(plan_match.group(1)) if plan_match else None
    passed = 0
    failed = 0
    skipped = 0
    cases: list[dict[str, str]] = []
    seen_cases: dict[str, str] = {}
    duplicates: list[str] = []
    conflicts: list[str] = []
    for match in case_matches:
        outcome = match.group(1).lower()
        rest = clean_inline(match.group(2))
        upper = rest.upper()
        is_skip = "# SKIP" in upper or "# TODO" in upper
        if outcome == "ok":
            if is_skip:
                skipped += 1
                status = "skipped"
            else:
                passed += 1
                status = "passed"
        else:
            failed += 1
            status = "failed"
        cleaned_rest = re.sub(r"^\d+\s*(?:-\s*)?", "", rest).strip()
        cleaned_rest = re.sub(r"\s*#\s*(?:SKIP|TODO).*$", "", cleaned_rest, flags=re.IGNORECASE).strip()
        case_name = cleaned_rest or f"case-{len(cases)+1}"
        if case_name in seen_cases:
            if case_name not in duplicates:
                duplicates.append(case_name)
            if seen_cases[case_name] != status and case_name not in conflicts:
                conflicts.append(case_name)
        else:
            seen_cases[case_name] = status
        if len(cases) < _MAX_RECORDED_CASES:
            cases.append({"name": case_name, "status": status})

    discovered = planned if planned is not None else len(case_matches)
    executed = passed + failed
    attribute_mismatch = planned is not None and planned != len(case_matches)
    return {
        "framework": "tap",
        "tests_discovered": discovered,
        "tests_executed": executed,
        "tests_passed": passed,
        "tests_failed": failed,
        "tests_skipped": skipped,
        "test_errors": 0,
        "test_cases": cases,
        "duplicate_cases": duplicates[:50],
        "conflicting_cases": conflicts[:50],
        "attribute_mismatch": attribute_mismatch,
        "report_source": "stdout_summary",
    }


def parse_unittest_output(text: str) -> dict[str, object] | None:
    """Parse standard Python ``unittest`` runner output."""

    ran_match = _UNITTEST_RAN_RE.search(text)
    if ran_match is None:
        return None
    ran = int(ran_match.group(1))
    after = text[ran_match.end() :]
    failed = 0
    errors = 0
    skipped = 0
    if "FAILED" in after or "OK" in after:
        tail = after.splitlines()
        for line in tail:
            if line.startswith(("FAILED", "OK")):
                mf = re.search(r"\bfailures=(\d+)", line, re.IGNORECASE)
                me = re.search(r"\berrors=(\d+)", line, re.IGNORECASE)
                ms = re.search(r"\bskipped=(\d+)", line, re.IGNORECASE)
                if mf:
                    failed = int(mf.group(1))
                if me:
                    errors = int(me.group(1))
                if ms:
                    skipped = int(ms.group(1))
    passed = max(0, ran - failed - errors - skipped)
    executed = max(0, ran - skipped)
    return {
        "framework": "unittest",
        "tests_discovered": ran,
        "tests_executed": executed,
        "tests_passed": passed,
        "tests_failed": failed,
        "tests_skipped": skipped,
        "test_errors": errors,
        "test_cases": [],
        "report_source": "stdout_summary",
    }


def parse_pytest_output(text: str) -> dict[str, object] | None:
    """Parse pytest summary lines into structured test counts."""

    collected_match = _PYTEST_COLLECTED_RE.search(text)
    summary_hits = {
        kind.lower(): int(count)
        for count, kind in _PYTEST_COUNT_RE.findall(text)
    }
    if collected_match is None and not summary_hits:
        return None
    # Restrict summary hits cleanly when pytest header or summary markers appear.
    if "pytest" not in text.lower() and "no tests ran" not in text.lower() and collected_match is None:
        return None

    passed = summary_hits.get("passed", 0)
    failed = summary_hits.get("failed", 0)
    skipped = summary_hits.get("skipped", 0)
    errors = summary_hits.get("error", 0) + summary_hits.get("errors", 0)
    xpassed = summary_hits.get("xpassed", 0)
    xfailed = summary_hits.get("xfailed", 0)
    discovered = (
        int(collected_match.group(1))
        if collected_match
        else (passed + failed + skipped + errors + xpassed + xfailed)
    )
    executed = passed + failed + errors + xpassed + xfailed
    return {
        "framework": "pytest",
        "tests_discovered": discovered,
        "tests_executed": executed,
        "tests_passed": passed,
        "tests_failed": failed,
        "tests_skipped": skipped,
        "test_errors": errors,
        "test_cases": [],
        "report_source": "stdout_summary",
    }


def parse_stdout_test_summary(combined_output: str) -> dict[str, object]:
    """Attempt TAP, unittest, and pytest parsing on bounded sanitized output."""

    for parser in (parse_tap_report, parse_unittest_output, parse_pytest_output):
        parsed = parser(combined_output)
        if parsed is not None:
            return parsed
    return {
        "framework": "unknown",
        "tests_discovered": None,
        "tests_executed": None,
        "tests_passed": None,
        "tests_failed": None,
        "tests_skipped": None,
        "test_errors": None,
        "test_cases": [],
        "report_source": "exit_code_only",
    }


def run_and_collect_test_evidence(
    command: tuple[str, ...] | list[str],
    root: Path,
    policy: ExecutionPolicy,
    *,
    report_path: str | None = None,
    report_format: str = "auto",
) -> dict[str, object]:
    """Execute test command cleanly under ``ExecutionPolicy`` and build structured evidence."""

    pre_digest: str | None = None
    pre_mtime_ns: int | None = None
    if report_path is not None:
        pre_target = repo_path(root, posix(report_path))
        if pre_target is not None and pre_target.is_file():
            try:
                pre_mtime_ns = pre_target.stat().st_mtime_ns
                raw_pre = safe_read_bytes(root, posix(report_path), max_bytes=DEFAULT_BUDGET.max_xml_bytes)
                if raw_pre is not None:
                    pre_digest = hashlib.sha256(raw_pre).hexdigest()
            except OSError:
                pass

    exec_res: ExecutionResult = execute_command(command, root, policy)
    combined = (exec_res.stdout + "\n" + exec_res.stderr).strip()

    parsed: dict[str, object] | None = None
    stale_report = False
    malformed_report: str | None = None
    report_digest: str | None = None

    if report_path is not None:
        rel = posix(report_path)
        target = repo_path(root, rel)
        if target is None or not target.is_file():
            malformed_report = f"declared test report missing: {rel}"
        else:
            try:
                st = target.stat()
                raw = safe_read_bytes(root, rel, max_bytes=DEFAULT_BUDGET.max_xml_bytes)
                if raw is None:
                    malformed_report = f"declared test report unreadable or oversized: {rel}"
                else:
                    report_digest = hashlib.sha256(raw).hexdigest()
                    if pre_digest is not None and report_digest == pre_digest and pre_mtime_ns == st.st_mtime_ns:
                        stale_report = True
                    text = redact_secrets(raw.decode("utf-8", errors="replace"))
                    fmt = report_format.lower()
                    if fmt in ("auto", "junit", "junit-xml"):
                        parsed = parse_junit_xml_report(text)
                    elif fmt == "tap":
                        parsed = parse_tap_report(text)
                        if parsed is None:
                            malformed_report = f"report {rel} is not valid TAP"
                        else:
                            parsed["report_source"] = "structured_file"
                    else:
                        malformed_report = f"unsupported test report format: {report_format}"
            except (OSError, ResourceLimitError) as exc:
                malformed_report = clean_inline(exc)

    if parsed is None:
        parsed = parse_stdout_test_summary(combined)

    tests_discovered = parsed.get("tests_discovered")
    tests_executed = parsed.get("tests_executed")
    tests_passed = parsed.get("tests_passed")
    tests_failed = parsed.get("tests_failed")
    tests_skipped = parsed.get("tests_skipped")
    test_errors = parsed.get("test_errors")

    empty_suite = (
        (isinstance(tests_executed, int) and tests_executed == 0)
        or (parsed.get("framework") == "pytest" and exec_res.exit_code == 5)
    )
    count_mismatch = bool(parsed.get("attribute_mismatch")) or bool(parsed.get("conflicting_cases"))
    if (
        isinstance(tests_discovered, int)
        and isinstance(tests_passed, int)
        and isinstance(tests_failed, int)
        and isinstance(test_errors, int)
        and isinstance(tests_skipped, int)
    ):
        if tests_passed + tests_failed + test_errors + tests_skipped > tests_discovered:
            count_mismatch = True
    if (
        isinstance(tests_executed, int)
        and isinstance(tests_passed, int)
        and isinstance(tests_failed, int)
        and isinstance(test_errors, int)
    ):
        if tests_passed + tests_failed + test_errors != tests_executed:
            count_mismatch = True

    contradictory = count_mismatch
    if exec_res.exit_code == 0 and (
        (isinstance(tests_failed, int) and tests_failed > 0)
        or (isinstance(test_errors, int) and test_errors > 0)
    ):
        contradictory = True
    if exec_res.timed_out and not count_mismatch:
        contradictory = False

    return {
        "kind": "command",
        "command": list(exec_res.command),
        "executed": exec_res.executed,
        "exit_code": exec_res.exit_code,
        "timed_out": exec_res.timed_out,
        "duration_ms": exec_res.duration_ms,
        "truncated": exec_res.truncated,
        "output_sha256": exec_res.output_sha256,
        "stdout_bytes": exec_res.stdout_bytes,
        "stderr_bytes": exec_res.stderr_bytes,
        "framework": parsed.get("framework", "unknown"),
        "report_source": parsed.get("report_source", "exit_code_only"),
        "report_path": posix(report_path) if report_path else None,
        "report_digest": report_digest,
        "tests_discovered": tests_discovered,
        "tests_executed": tests_executed,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "tests_skipped": tests_skipped,
        "test_errors": test_errors,
        "test_cases": parsed.get("test_cases", []),
        "duplicate_cases": parsed.get("duplicate_cases", []),
        "conflicting_cases": parsed.get("conflicting_cases", []),
        "count_mismatch": count_mismatch,
        "empty_suite": empty_suite,
        "stale_report": stale_report,
        "malformed_report": malformed_report,
        "contradictory": contradictory,
        "provenance": exec_res.provenance(),
    }
