#!/usr/bin/env python3
"""Hypothesis property/fuzz harness for security-sensitive ctxproof parsers and renderers.

Requires optional dev dependency ``hypothesis`` (never required at runtime).
Records deterministic seed, tool version, targets, example counts, duration, and failures.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hypothesis  # noqa: E402
from hypothesis import HealthCheck, Phase, settings, strategies as st  # noqa: E402

from ctxproof.agent import ContractError, parse_contract  # noqa: E402
from ctxproof.budgets import (  # noqa: E402
    ResourceLimitError,
    measure_json_depth,
    parse_json_bounded,
    safe_parse_xml,
)
from ctxproof.diffparse import parse_unified_diff  # noqa: E402
from ctxproof.evidence import EvidenceError, verify_manifest  # noqa: E402
from ctxproof.mcp import McpServer, serve_stdio  # noqa: E402
from ctxproof.model import ChangeSet, FileChange, Finding, Line, Report  # noqa: E402
from ctxproof.paths import detect_path_collisions, has_unsafe_path_shape, repo_path  # noqa: E402
from ctxproof.policy import PolicyError, parse_policy  # noqa: E402
from ctxproof.render import (  # noqa: E402
    render_html,
    render_json,
    render_junit,
    render_markdown,
    render_sarif,
    render_text,
)
from ctxproof.test_evidence import (  # noqa: E402
    parse_junit_xml_report,
    parse_pytest_output,
    parse_tap_report,
    parse_unittest_output,
)

EXAMPLES = 300


def _run_target(name: str, fn) -> dict[str, object]:
    t0 = time.perf_counter()
    failures: list[str] = []
    try:
        fn()
    except Exception as exc:  # pragma: no cover - surfaced in report
        failures.append(f"{type(exc).__name__}: {exc}")
    elapsed = round(time.perf_counter() - t0, 3)
    return {
        "target": name,
        "examples": EXAMPLES,
        "duration_s": elapsed,
        "failures": failures,
        "status": "PASS" if not failures else "FAIL",
    }


def _fuzz_settings() -> settings:
    return settings(
        max_examples=EXAMPLES,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
        phases=[Phase.explicit, Phase.reuse, Phase.generate, Phase.shrink],
        derandomize=True,
    )


def fuzz_diffparse() -> None:
    @_fuzz_settings()
    @hypothesis.given(st.text(max_size=2000))
    def inner(raw: str) -> None:
        changes = parse_unified_diff(raw)
        assert isinstance(changes, list)

    inner()


def fuzz_bounded_json_and_xml() -> None:
    @_fuzz_settings()
    @hypothesis.given(st.text(max_size=1500))
    def inner(raw: str) -> None:
        depth = measure_json_depth(raw)
        assert depth >= 0
        try:
            parse_json_bounded(raw, max_bytes=2048, max_depth=16)
        except ResourceLimitError:
            pass
        try:
            safe_parse_xml(raw, max_bytes=2048, max_elements=64, max_depth=16)
        except ResourceLimitError:
            pass

    inner()


def fuzz_paths() -> None:
    tmp_root = Path(tempfile.gettempdir()) / "ctxproof-fuzz-root"
    tmp_root.mkdir(parents=True, exist_ok=True)

    @_fuzz_settings()
    @hypothesis.given(st.lists(st.text(max_size=80), max_size=15), st.text(max_size=120))
    def inner(items: list[str], rel: str) -> None:
        _ = has_unsafe_path_shape(rel)
        resolved = repo_path(tmp_root, rel)
        if resolved is not None:
            assert str(tmp_root.resolve()) in str(resolved)
        cols = detect_path_collisions(items)
        assert isinstance(cols, list)

    inner()


def fuzz_contracts_and_policy() -> None:
    json_like = st.recursive(
        st.none() | st.booleans() | st.integers(-1000, 1000) | st.text(max_size=40),
        lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=16), children, max_size=6),
        max_leaves=25,
    )

    @_fuzz_settings()
    @hypothesis.given(json_like)
    def inner(obj: object) -> None:
        if isinstance(obj, dict):
            try:
                parse_contract(obj, source="fuzz")
            except ContractError:
                pass
            try:
                parse_policy(obj, source="fuzz")
            except PolicyError:
                pass

    inner()


def fuzz_test_evidence_parsers() -> None:
    @_fuzz_settings()
    @hypothesis.given(st.text(max_size=1500))
    def inner(raw: str) -> None:
        parse_tap_report(raw)
        parse_unittest_output(raw)
        parse_pytest_output(raw)
        try:
            parse_junit_xml_report(raw, max_bytes=2048)
        except ResourceLimitError:
            pass

    inner()


def fuzz_mcp_stdio() -> None:
    with tempfile.TemporaryDirectory(prefix="ctxproof-fuzz-mcp-") as tmp:
        import subprocess
        subprocess.run(["git", "init", "-q", "-b", "main", tmp], check=True)
        srv = McpServer(Path(tmp))

        @_fuzz_settings()
        @hypothesis.given(st.text(max_size=400))
        def inner(line: str) -> None:
            out = io.StringIO()
            serve_stdio(srv, io.StringIO(line + "\n"), out, max_message_bytes=512)
            for resp_line in out.getvalue().splitlines():
                if resp_line.strip():
                    parsed = json.loads(resp_line)
                    assert parsed.get("jsonrpc") == "2.0"

        inner()


def fuzz_render_and_evidence_verify() -> None:
    with tempfile.TemporaryDirectory(prefix="ctxproof-fuzz-ev-") as tmp:
        import subprocess
        subprocess.run(["git", "init", "-q", "-b", "main", tmp], check=True)
        root = Path(tmp)
        json_like = st.recursive(
            st.none() | st.booleans() | st.integers(-10, 10) | st.text(max_size=30),
            lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c, max_size=5),
            max_leaves=16,
        )

        @_fuzz_settings()
        @hypothesis.given(st.text(max_size=80), st.text(max_size=120), json_like)
        def inner(path_txt: str, msg_txt: str, obj: object) -> None:
            changes = ChangeSet(files=[FileChange(path="a.py", status="modified", added=[Line(1, msg_txt)])], mode="worktree", label="wt")
            report = Report(
                repository=path_txt or "repo",
                mode="worktree",
                label=path_txt,
                changes=changes,
                findings=[Finding(rule="DOC003", message=msg_txt or "msg", file=path_txt, line=1)],
            )
            for fn in (render_text, render_json, render_markdown, render_sarif, render_html, render_junit):
                out = fn(report)
                assert isinstance(out, str)
            if isinstance(obj, dict):
                try:
                    res = verify_manifest(root, obj)
                    assert res["status"] in {"valid", "stale", "invalid", "unverifiable"}
                except EvidenceError:
                    pass

        inner()


def main() -> int:
    targets = [
        ("diffparse.parse_unified_diff", fuzz_diffparse),
        ("budgets.json_and_xml", fuzz_bounded_json_and_xml),
        ("paths.containment_and_collisions", fuzz_paths),
        ("contracts_and_policy.parsers", fuzz_contracts_and_policy),
        ("test_evidence.parsers", fuzz_test_evidence_parsers),
        ("mcp.stdio_protocol", fuzz_mcp_stdio),
        ("render_and_evidence.verify", fuzz_render_and_evidence_verify),
    ]
    results = [_run_target(name, fn) for name, fn in targets]
    payload = {
        "tool": f"hypothesis {hypothesis.__version__}",
        "python": sys.version.split()[0],
        "derandomized_seed": True,
        "examples_per_target": EXAMPLES,
        "targets": results,
        "total_failures": sum(len(r["failures"]) for r in results),
    }
    print(json.dumps(payload, indent=2))
    return 0 if payload["total_failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
