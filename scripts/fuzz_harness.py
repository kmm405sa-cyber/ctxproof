#!/usr/bin/env python3
"""Hypothesis property/fuzz harness for security-sensitive ctxproof parsers and renderers.

Requires optional dev dependency ``hypothesis`` (never required at runtime).
Records deterministic seed, tool version, targets, example counts, duration, and failures.
"""

from __future__ import annotations

import argparse
import io
import json
import stat
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hypothesis  # noqa: E402
from hypothesis import HealthCheck, Phase, settings, strategies as st  # noqa: E402

from ctxproof.agent import ContractError, parse_contract  # noqa: E402
from ctxproof.archives import ArchiveSecurityError, validate_zip_archive  # noqa: E402
from ctxproof.budgets import (  # noqa: E402
    ResourceLimitError,
    measure_json_depth,
    parse_json_bounded,
    safe_parse_xml,
)
from ctxproof.catalog import CONFIDENCE_LEVELS, RULES  # noqa: E402
from ctxproof.diffparse import parse_unified_diff  # noqa: E402
from ctxproof.evidence import EvidenceError, verify_manifest  # noqa: E402
from ctxproof.lang_parsers import (  # noqa: E402
    MAX_LEXER_CHARS,
    SyntaxAnalysisResult,
    analyze_syntax,
    lex_source,
)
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

DEFAULT_EXAMPLES = 300
_SAFE_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=60)
_LEX_LANGS = (
    "python",
    "javascript",
    "typescript",
    "go",
    "rust",
    "java",
    "c",
    "cpp",
    "csharp",
    "ruby",
    "php",
    "bash",
    "powershell",
    "lua",
    "luau",
    "sql",
    "unknown",
)
_SYNTAX_PATHS = (
    "a.js",
    "a.ts",
    "a.go",
    "a.rs",
    "a.java",
    "a.c",
    "a.cpp",
    "a.cs",
    "a.rb",
    "a.php",
    "a.sh",
    "a.ps1",
    "a.lua",
    "a.luau",
    "a.sql",
    "a.txt",
)


def _run_target(name: str, fn, examples: int) -> dict[str, object]:
    t0 = time.perf_counter()
    failures: list[str] = []
    try:
        fn(examples)
    except Exception as exc:  # pragma: no cover - surfaced in report
        failures.append(f"{type(exc).__name__}: {exc}")
    elapsed = round(time.perf_counter() - t0, 3)
    return {
        "target": name,
        "examples": examples,
        "duration_s": elapsed,
        "failures": failures,
        "status": "PASS" if not failures else "FAIL",
    }


def _fuzz_settings(examples: int) -> settings:
    return settings(
        max_examples=examples,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
        phases=[Phase.explicit, Phase.reuse, Phase.generate, Phase.shrink],
        derandomize=True,
    )


def fuzz_diffparse(examples: int) -> None:
    @_fuzz_settings(examples)
    @hypothesis.given(st.text(max_size=2000))
    def inner(raw: str) -> None:
        changes = parse_unified_diff(raw)
        assert isinstance(changes, list)

    inner()


def fuzz_bounded_json_and_xml(examples: int) -> None:
    @_fuzz_settings(examples)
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


def fuzz_paths(examples: int) -> None:
    tmp_root = Path(tempfile.gettempdir()) / "ctxproof-fuzz-root"
    tmp_root.mkdir(parents=True, exist_ok=True)

    @_fuzz_settings(examples)
    @hypothesis.given(st.lists(st.text(max_size=80), max_size=15), st.text(max_size=120))
    def inner(items: list[str], rel: str) -> None:
        _ = has_unsafe_path_shape(rel)
        resolved = repo_path(tmp_root, rel)
        if resolved is not None:
            assert str(tmp_root.resolve()) in str(resolved)
        cols = detect_path_collisions(items)
        assert isinstance(cols, list)

    inner()


def fuzz_contracts_and_policy(examples: int) -> None:
    json_like = st.recursive(
        st.none() | st.booleans() | st.integers(-1000, 1000) | _SAFE_TEXT,
        lambda children: st.lists(children, max_size=5) | st.dictionaries(_SAFE_TEXT, children, max_size=6),
        max_leaves=25,
    )

    @_fuzz_settings(examples)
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


def fuzz_policy_parse(examples: int) -> None:
    rule_ids = st.sampled_from(sorted(RULES) + ["FAKE999", "sp001", ""])
    str_items = st.lists(_SAFE_TEXT, max_size=6)
    policy_fields = st.fixed_dictionaries(
        {},
        optional={
            "id": st.none() | st.integers() | _SAFE_TEXT,
            "description": _SAFE_TEXT,
            "extends": st.none() | _SAFE_TEXT | st.integers(),
            "fail_on": st.sampled_from(["error", "warning", "info", "never", "bad", ""]) | st.integers(),
            "min_confidence": st.sampled_from(list(CONFIDENCE_LEVELS) + ["certain", ""]) | st.none(),
            "required_rules": st.lists(rule_ids, max_size=5) | _SAFE_TEXT,
            "forbidden_suppressions": st.lists(rule_ids, max_size=4),
            "forbidden_findings": st.lists(rule_ids, max_size=4),
            "allow_execution": st.booleans() | _SAFE_TEXT,
            "allowed_commands": st.lists(str_items, max_size=3) | _SAFE_TEXT,
            "require_sandbox": st.booleans() | st.integers(0, 1),
            "require_signature": st.booleans(),
            "require_policy_signature": st.booleans(),
            "trust_store": st.none() | _SAFE_TEXT,
            "require_complete_coverage": st.booleans(),
            "require_fresh_evidence": st.booleans(),
            "require_structured_tests": st.booleans(),
            "min_tests": st.integers(-3, 20) | st.booleans(),
            "allowed_paths": str_items,
            "forbidden_paths": str_items,
            "max_files": st.integers(-2, 100) | st.booleans(),
            "max_lines": st.integers(-2, 500) | st.booleans(),
            "max_risk_score": st.integers(-10, 120) | st.booleans(),
            "required_claims": str_items,
            "blocked_packages": str_items,
            "allowed_package_sources": str_items,
            "block_config_weakening": st.booleans(),
            "extra_unknown": st.integers(),
        },
    )
    doc_strat = st.fixed_dictionaries(
        {"policy": policy_fields | st.just("not-a-table")},
        optional={"schema": st.integers(0, 5) | _SAFE_TEXT, "extra_top": st.booleans()},
    )

    @_fuzz_settings(examples)
    @hypothesis.given(doc_strat)
    def inner(doc: dict) -> None:
        try:
            pol = parse_policy(doc, source="fuzz-policy")
            digest = pol.policy_digest()
            assert len(digest) == 64
        except PolicyError:
            pass

    inner()


def fuzz_lang_parsers_lex(examples: int) -> None:
    snippet_tokens = st.lists(
        st.sampled_from(
            [
                "// comment\n",
                "/* nested /* c */ */\n",
                "--[[ lua ]]\n",
                "-- sql\n",
                "<# ps #>\n",
                "# sh\n",
                'r#"raw"#',
                "`tpl ${x}`",
                "'char'",
                "/regex/gi",
                "eval(x)",
                "unsafe { }",
                "catch (e) {}",
                "expect(true).toBe(true)",
                "xp_cmdshell",
                "loadstring(a)",
                "\n",
                " ",
                "\\",
                '"',
            ]
        )
        | st.text(max_size=40),
        max_size=15,
    ).map("".join)

    @_fuzz_settings(examples)
    @hypothesis.given(st.sampled_from(_LEX_LANGS) | _SAFE_TEXT, snippet_tokens)
    def inner(lang: str, code: str) -> None:
        tokens, stripped = lex_source(lang, code)
        assert isinstance(tokens, list)
        assert isinstance(stripped, str)
        if len(code) <= MAX_LEXER_CHARS:
            assert stripped.count("\n") == code.count("\n")
        for tok in tokens:
            assert tok.line >= 1
            assert tok.col >= 1

    inner()


def fuzz_lang_parsers_analyze(examples: int) -> None:
    code_strat = st.lists(
        st.sampled_from(
            [
                "export function f(x: number) { try { return x; } catch (e) {} }\n",
                "pub fn g<'a>(s: &'a str) -> &'a str { unsafe { s } }\n",
                "local function h(v) return [[ok]] end\n",
                "CREATE VIEW v1 AS SELECT 1;\n",
                "func Run(id int) int { return id }\n",
                "/* comment */ eval(x);\n",
                "--[[ comment ]] loadstring(x)\n",
                "test('t', () => { expect(true).toBe(true); });\n",
            ]
        )
        | st.text(max_size=50),
        max_size=12,
    ).map("".join)

    @_fuzz_settings(examples)
    @hypothesis.given(st.sampled_from(_SYNTAX_PATHS), code_strat)
    def inner(path: str, code: str) -> None:
        res = analyze_syntax(path, code)
        assert isinstance(res, SyntaxAnalysisResult)
        as_dict = res.to_dict()
        assert isinstance(as_dict, dict)
        assert isinstance(res.symbols, tuple)
        assert isinstance(res.imports, tuple)

    inner()


def fuzz_archives_validate_zip(examples: int) -> None:
    with tempfile.TemporaryDirectory(prefix="ctxproof-fuzz-zip-") as tmp:
        zip_path = Path(tmp) / "fuzz.zip"
        entry_name = st.sampled_from(
            [
                "manifest.json",
                "bundle.json",
                "../../evil.txt",
                "/abs/path.txt",
                "dir\\slash.txt",
                "C:drive.txt",
                "CON.txt",
                "sub/ok.txt",
            ]
        ) | st.text(alphabet=st.characters(blacklist_categories=("Cs",), min_codepoint=1, max_codepoint=127), max_size=40)
        entry_item = st.tuples(
            entry_name,
            st.binary(max_size=2048) | st.just(b"A" * 80_000),
            st.booleans(),
        )
        archive_strat = st.one_of(
            st.tuples(st.just("raw"), st.binary(max_size=1024)),
            st.tuples(st.just("zip"), st.lists(entry_item, max_size=8)),
        )

        @_fuzz_settings(examples)
        @hypothesis.given(archive_strat)
        def inner(spec: tuple[str, object]) -> None:
            kind, payload = spec
            if kind == "raw":
                zip_path.write_bytes(payload)  # type: ignore[arg-type]
            else:
                with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for name, data, is_sym in payload:  # type: ignore[misc]
                        info = zipfile.ZipInfo(filename=name)
                        if is_sym:
                            info.external_attr = (stat.S_IFLNK | 0o777) << 16
                        zf.writestr(info, data)
            try:
                members = validate_zip_archive(
                    zip_path,
                    max_entries=16,
                    max_total_bytes=128 * 1024,
                    max_entry_bytes=64 * 1024,
                    max_compression_ratio=50.0,
                )
            except ArchiveSecurityError:
                return
            total = 0
            for key, blob in members.items():
                assert not has_unsafe_path_shape(key)
                assert "\\" not in key
                assert not key.startswith("/")
                total += len(blob)
            assert total <= 128 * 1024

        inner()


def fuzz_test_evidence_parsers(examples: int) -> None:
    @_fuzz_settings(examples)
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


def fuzz_mcp_stdio(examples: int) -> None:
    with tempfile.TemporaryDirectory(prefix="ctxproof-fuzz-mcp-") as tmp:
        import subprocess
        subprocess.run(["git", "init", "-q", "-b", "main", tmp], check=True)
        srv = McpServer(Path(tmp))

        @_fuzz_settings(examples)
        @hypothesis.given(st.text(max_size=400))
        def inner(line: str) -> None:
            out = io.StringIO()
            serve_stdio(srv, io.StringIO(line + "\n"), out, max_message_bytes=512)
            for resp_line in out.getvalue().splitlines():
                if resp_line.strip():
                    parsed = json.loads(resp_line)
                    assert parsed.get("jsonrpc") == "2.0"

        inner()


def fuzz_render_and_evidence_verify(examples: int) -> None:
    with tempfile.TemporaryDirectory(prefix="ctxproof-fuzz-ev-") as tmp:
        import subprocess
        subprocess.run(["git", "init", "-q", "-b", "main", tmp], check=True)
        root = Path(tmp)
        json_like = st.recursive(
            st.none() | st.booleans() | st.integers(-10, 10) | st.text(max_size=30),
            lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c, max_size=5),
            max_leaves=16,
        )

        @_fuzz_settings(examples)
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run deterministic Hypothesis fuzz targets for ctxproof.")
    parser.add_argument(
        "--iterations",
        "-n",
        type=int,
        default=DEFAULT_EXAMPLES,
        help=f"Hypothesis examples per target (default: {DEFAULT_EXAMPLES}).",
    )
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error("--iterations must be a positive integer")
    examples = args.iterations

    targets = [
        ("diffparse.parse_unified_diff", fuzz_diffparse),
        ("budgets.json_and_xml", fuzz_bounded_json_and_xml),
        ("paths.containment_and_collisions", fuzz_paths),
        ("contracts_and_policy.parsers", fuzz_contracts_and_policy),
        ("policy.parse_policy", fuzz_policy_parse),
        ("lang_parsers.lex_source", fuzz_lang_parsers_lex),
        ("lang_parsers.analyze_syntax", fuzz_lang_parsers_analyze),
        ("archives.validate_zip_archive", fuzz_archives_validate_zip),
        ("test_evidence.parsers", fuzz_test_evidence_parsers),
        ("mcp.stdio_protocol", fuzz_mcp_stdio),
        ("render_and_evidence.verify", fuzz_render_and_evidence_verify),
    ]
    results = [_run_target(name, fn, examples) for name, fn in targets]
    payload = {
        "tool": f"hypothesis {hypothesis.__version__}",
        "python": sys.version.split()[0],
        "derandomized_seed": True,
        "examples_per_target": examples,
        "targets": results,
        "total_failures": sum(len(r["failures"]) for r in results),
    }
    print(json.dumps(payload, indent=2))
    return 0 if payload["total_failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
