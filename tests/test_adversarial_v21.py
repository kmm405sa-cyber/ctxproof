"""Adversarial security, compatibility, isolation, and v2.1 regression tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import jsonschema
except ImportError:  # pragma: no cover - optional dev dependency only
    jsonschema = None

from ctxproof.agent import parse_contract, verify_contract
from ctxproof.budgets import ResourceBudget
from ctxproof.catalog import RULES
from ctxproof.depgraph import build_graph
from ctxproof.evidence import build_manifest, verify_manifest
from ctxproof.gitio import GitError, collect_changes, find_repo_root, inspect_git_state, run_git
from ctxproof.mcp import McpServer, serve_stdio
from ctxproof.model import ChangeSet, FileChange, Finding, Line, Report
from ctxproof.paths import detect_path_collisions, has_unsafe_path_shape, repo_path
from ctxproof.render import render, render_html, render_markdown, render_sarif, render_text
from ctxproof.rules import run_rules_detailed
from ctxproof.scanner import scan
from tests.helpers import GitRepo, invoke


class AdversarialGitAndPathTests(unittest.TestCase):
    def test_malicious_local_git_config_cannot_run_external_diff_or_fsmonitor(self) -> None:
        with GitRepo({"src/a.py": "x = 1\n"}) as repo:
            marker = repo.root / "pwned.txt"
            repo.git("config", "diff.external", f'"{sys.executable}" -c "import pathlib; pathlib.Path(\'{marker.as_posix()}\').write_text(\'pwned\')"')
            repo.git("config", "core.fsmonitor", f"{sys.executable} -c pass")
            repo.write("src/a.py", "x = 2\n")
            report = repo.scan()
            self.assertEqual(report.changes.files_changed, 1)
            self.assertFalse(marker.exists())

    def test_git_option_injection_and_bare_repo_rejected(self) -> None:
        with GitRepo() as repo:
            for ref in ("--output=/tmp/evil", "-u", "bad\nref"):
                with self.subTest(ref=ref):
                    with self.assertRaises(GitError):
                        collect_changes(repo.root, base=ref)
                    with self.assertRaises(GitError):
                        collect_changes(repo.root, range_spec=ref)

        with tempfile.TemporaryDirectory() as tmp:
            bare = Path(tmp) / "bare.git"
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            with self.assertRaises(GitError):
                find_repo_root(bare)

    def test_unsafe_paths_dos_devices_unc_and_case_unicode_collisions(self) -> None:
        for unsafe in ("\\\\server\\share\\x", "\\\\.\\PhysicalDrive0", "src/CON.py", "NUL", "a/../b", "C:/x"):
            with self.subTest(unsafe=unsafe):
                self.assertTrue(has_unsafe_path_shape(unsafe))
                self.assertIsNone(repo_path(Path("."), unsafe))

        collisions = detect_path_collisions(["src/Auth.py", "src/auth.py", "docs/caf\u00e9.md", "docs/cafe\u0301.md"])
        kinds = {c["kind"] for c in collisions}
        self.assertEqual(kinds, {"case", "unicode"})


class AdversarialSubmoduleTests(unittest.TestCase):
    def test_submodule_states_and_recursive_limit_without_remote_fetch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-sub-") as tmp:
            base = Path(tmp)
            sub_origin = GitRepo({"sub.py": "VAL = 1\n"})
            self.addCleanup(sub_origin.cleanup)
            main_repo = GitRepo({"app.py": "import os\n"})
            self.addCleanup(main_repo.cleanup)

            # Allow file protocol ONLY inside our test fixture setup so local clone works,
            # while ctxproof's own git wrapper runs with protocol.file.allow=never cleanly!
            main_repo.git("-c", "protocol.file.allow=always", "-c", "core.autocrlf=false", "submodule", "-q", "add", str(sub_origin.root), "vendor/submod")
            subprocess.run(["git", "-C", str(main_repo.root / "vendor" / "submod"), "config", "core.autocrlf", "false"], check=True)
            main_repo.git("commit", "-q", "-m", "add submodule")

            state_clean = inspect_git_state(main_repo.root, include_submodules=True)
            self.assertEqual(state_clean["submodules"]["entries"][0]["state"], "clean")

            # Make submodule dirty -> detected without modifying parent repo
            sub_checkout = main_repo.root / "vendor" / "submod"
            (sub_checkout / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            state_dirty = inspect_git_state(main_repo.root)
            self.assertEqual(state_dirty["submodules"]["entries"][0]["state"], "dirty")
            (sub_checkout / "untracked.txt").unlink()

            # Advance submodule HEAD -> commit_mismatch
            subprocess.run(["git", "-C", str(sub_checkout), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(sub_checkout), "config", "user.email", "t@example.com"], check=True)
            (sub_checkout / "extra.py").write_text("Z = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(sub_checkout), "add", "extra.py"], check=True)
            subprocess.run(["git", "-C", str(sub_checkout), "commit", "-q", "-m", "bump"], check=True)
            state_mismatch = inspect_git_state(main_repo.root)
            self.assertEqual(state_mismatch["submodules"]["entries"][0]["state"], "commit_mismatch")


class AdversarialSchemaRenderAndClaimTests(unittest.TestCase):
    def test_v2_claims_contracts_and_sandbox_fail_closed(self) -> None:
        with GitRepo(
            {
                "src/mod.py": "def keep(x: int) -> int:\n    return x\n",
                "src/legacy.py": "def drop():\n    return 1\n",
                "pyproject.toml": '[project]\nname = "demo"\nversion = "1.0"\ndependencies = ["idna==3.7"]\n',
                "docs/keep.md": "protected doc\n",
            }
        ) as repo:
            repo.write(
                "src/mod.py",
                "def keep(x: int, *, flag: bool = False) -> int:\n    return x\n\nMARKER_OK = 42\n",
            )
            repo.write("src/legacy.py", "# cleaned\n")
            repo.write(
                "pyproject.toml",
                '[project]\nname = "demo"\nversion = "2.0"\ndependencies = ["idna==3.7", "packaging==24.0"]\n',
            )
            contract = parse_contract(
                {
                    "schema": 2,
                    "task": {"id": "v2-claims", "title": "Full v2 claims"},
                    "scope": {"allowed_paths": ["src/*", "pyproject.toml"], "forbidden_paths": ["docs/*"]},
                    "claims": [
                        {"id": "C1", "statement": "unchanged docs", "kind": "file_unchanged", "path": "docs/*"},
                        {"id": "C2", "statement": "scope ok", "kind": "scope_respected"},
                        {"id": "C3", "statement": "drop removed", "kind": "symbol_removed", "path": "src/legacy.py", "symbol": "drop"},
                        {"id": "C4", "statement": "keep compat", "kind": "api_compatible", "path": "src/mod.py"},
                        {"id": "C5", "statement": "keep sig changed", "kind": "signature_changed", "path": "src/mod.py", "symbol": "keep"},
                        {"id": "C6", "statement": "marker added", "kind": "content_changed", "path": "src/mod.py", "pattern": "^MARKER_OK"},
                        {"id": "C7", "statement": "packaging added", "kind": "dependency_changed", "path": "pyproject.toml", "package": "packaging"},
                        {"id": "C8", "statement": "version bumped", "kind": "config_changed", "path": "pyproject.toml", "key": "project.version"},
                    ],
                }
            )
            report = repo.scan()
            res = verify_contract(repo.root, contract, report)
            self.assertEqual(res.verdict, "verified", [c.to_dict() for c in res.claims])

            breaking_contract = parse_contract(
                {
                    "schema": 2,
                    "task": {"id": "break", "title": "Breaking API"},
                    "claims": [{"id": "B1", "statement": "compat", "kind": "api_compatible", "path": "src/legacy.py"}],
                }
            )
            self.assertEqual(verify_contract(repo.root, breaking_contract, report).verdict, "failed")

            # Sandbox fail-closed when --require-sandbox used without isolated OS backend
            cmd_contract = parse_contract(
                {
                    "schema": 2,
                    "task": {"id": "sb-test", "title": "Sandbox fail-closed"},
                    "claims": [{"id": "T1", "statement": "tests", "kind": "test_passes", "command": [sys.executable, "-c", "print(1)"]}],
                }
            )
            with mock.patch("ctxproof.execsec.shutil.which", return_value=None):
                sb_res = verify_contract(repo.root, cmd_contract, report, run_checks=True, require_sandbox=True)
                self.assertEqual(sb_res.verdict, "unverified")
                self.assertIn("no isolated backend", sb_res.claims[0].reason)

    def test_cross_repo_replay_and_legacy_v1_signature_refusal(self) -> None:
        with GitRepo({"README.md": "# R1\n"}) as r1, GitRepo({"README.md": "# R1\n"}) as r2:
            c = parse_contract({"schema": 2, "task": {"id": "replay", "title": "Replay"}, "claims": [{"id": "C1", "statement": "ok", "kind": "file_exists", "path": "README.md"}]})
            rep1 = r1.scan()
            ver1 = verify_contract(r1.root, c, rep1)
            m1 = build_manifest(r1.root, c, rep1, ver1, challenge_nonce="n1")
            replayed = verify_manifest(r2.root, m1)
            self.assertEqual(replayed["status"], "stale")
            self.assertEqual(replayed["freshness"], "replay_mismatch")

            wrong_nonce = verify_manifest(r1.root, m1, expected_nonce="different-nonce")
            self.assertEqual(wrong_nonce["freshness"], "replay_mismatch")

            v1 = build_manifest(r1.root, c, rep1, ver1, schema=1)
            v1_signed = {**v1, "signatures": [{"format": "ctxproof-sig-v1"}]}
            self.assertEqual(verify_manifest(r1.root, v1_signed)["status"], "invalid")

    def test_render_pipe_escape_html_severity_alignment_sarif_and_schema_sp_repo(self) -> None:
        changes = ChangeSet(files=[FileChange(path="a.py", status="modified", added=[Line(1, "x = 1")])], mode="worktree", label="wt")
        findings = [
            Finding(rule="SP001", message="secret <script>alert(1)</script>", file="", line=0),
            Finding(rule="REPO001", message="missing readme"),
            Finding(rule="DOC003", message="docs drift", file="a|b.py", line=3),
        ]
        report = Report(
            repository="my|repo",
            mode=changes.mode,
            label=changes.label,
            changes=changes,
            findings=findings,
            profile="def|ault",
            analysis={
                "coverage": {"coverage_complete": False, "limit_events": [{"resource": "file_bytes"}]},
                "rules_enabled": ["SP001", "REPO001", "DOC003"],
                "rules_failed": [{"rule": "AST001", "error": "boom"}],
                "policy": {"passed": False, "external_policy_applied": True, "violations": [{"code": "POL_TEST", "message": "policy hit"}]},
            },
        )
        # Validate SP/REPO rule IDs pass schemas/report-v2.schema.json
        if jsonschema is not None:
            rschema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "report-v2.schema.json").read_text(encoding="utf-8"))
            jsonschema.validate(instance=json.loads(json.dumps(report.to_dict())), schema=rschema)

        md = render_markdown(report)
        self.assertIn("`my\\|repo`", md)
        self.assertIn("Incomplete".lower(), md.lower())
        self.assertIn("POL_TEST", md)

        html_out = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn(".badge.high { color: var(--high); }", html_out)
        self.assertIn("Coverage incomplete", html_out)

        txt = render(report, "text", quiet=False, verbose=True)
        self.assertIn("  Risk     ", txt)
        self.assertIn("Coverage", txt)
        self.assertIn("Rule failures", txt)
        self.assertIn("Policy violations", txt)

        quiet_txt = render_text(report, quiet=True)
        self.assertNotIn("secret", quiet_txt)

        sarif = json.loads(render_sarif(report))
        for res in sarif["runs"][0]["results"]:
            self.assertNotIn("locations", res) if res["ruleId"] == "SP001" else None

    def test_mcp_hardening_limits_cancellation_and_redaction(self) -> None:
        with GitRepo() as repo:
            srv = McpServer(repo.root)
            # Oversized line > limit rejected cleanly
            out = []
            import io
            stdin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n' + ("x" * 200) + "\n")
            stdout = io.StringIO()
            serve_stdio(srv, stdin, stdout, max_message_bytes=120)
            responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 2)
            self.assertEqual(responses[0]["result"], {})
            self.assertEqual(responses[1]["error"]["code"], -32600)

            # Deeply nested JSON rejected cleanly
            deep = '{"jsonrpc":"2.0","id":2,"method":"ping","params":' + ("[" * 70) + "1" + ("]" * 70) + "}\n"
            stdout2 = io.StringIO()
            serve_stdio(srv, io.StringIO(deep), stdout2)
            err_resp = json.loads(stdout2.getvalue().splitlines()[0])
            self.assertEqual(err_resp["error"]["code"], -32700)

            # Cancelled request returns request cancelled error
            srv.handle_message({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}})
            cancel_resp = srv.handle_message({"jsonrpc": "2.0", "id": 99, "method": "ping"})
            self.assertEqual(cancel_resp["error"]["message"], "request cancelled")

    def test_rule_isolation_and_depgraph_truncation(self) -> None:
        with GitRepo({"src/a.py": "x = 1\n", "src/b.py": "y = 2\n", "src/c.py": "z = 3\n"}) as repo:
            repo.write("src/a.py", "x = 2\n")
            from ctxproof.context import Context
            from ctxproof.config import Config

            ctx = Context(repo.root, collect_changes(repo.root), Config())
            with mock.patch("ctxproof.rules.documentation.check_doc001", side_effect=RuntimeError("boom")):
                findings, meta = run_rules_detailed(ctx)
                self.assertTrue(any(item["rule"] == "DOC001" for item in meta["rules_failed"]))
                self.assertFalse(ctx.budget.coverage_complete)

            graph = build_graph(repo.root, ["src/a.py", "src/b.py", "src/c.py"], max_files=2)
            self.assertTrue(graph.truncated)
            self.assertEqual(len(graph.nodes), 2)

    def test_completions_and_module_entrypoint(self) -> None:
        for shell, marker in (
            ("bash", "_ctxproof_completions"),
            ("zsh", "#compdef ctxproof"),
            ("powershell", "Register-ArgumentCompleter"),
        ):
            code, out, err = invoke(["completions", shell])
            self.assertEqual(code, 0, err)
            self.assertIn(marker, out)

        proc = subprocess.run(
            [sys.executable, "-m", "ctxproof", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("ctxproof", proc.stdout)

    def test_contract_v2_and_evidence_v2_error_branches(self) -> None:
        from ctxproof.agent import ContractError
        from ctxproof.evidence import manifest_digest, reproducible_digest

        bad_contracts = [
            {"schema": 2, "task": {"id": "t"}, "scope": "bad", "claims": [{"id": "C1", "statement": "s", "kind": "docs_updated"}]},
            {"schema": 2, "task": {"id": "t"}, "scope": {"unknown": []}, "claims": [{"id": "C1", "statement": "s", "kind": "docs_updated"}]},
            {"schema": 2, "task": {"id": "t"}, "execution": {"allow_execution": "nope"}, "claims": [{"id": "C1", "statement": "s", "kind": "docs_updated"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "symbol_removed", "path": "a.py"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "file_unchanged"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "content_changed", "path": "a.py"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "dependency_changed", "path": "requirements.txt"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "config_changed", "path": "a.toml"}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "test_passes", "command": ["echo"], "min_tests": 0}]},
            {"schema": 2, "task": {"id": "t"}, "claims": [{"id": "C1", "statement": "s", "kind": "test_passes", "command": ["echo"], "report_format": "bogus"}]},
        ]
        for bad in bad_contracts:
            with self.subTest(bad=bad["claims"][0]["kind"]):
                with self.assertRaises(ContractError):
                    parse_contract(bad)

        # Missing or malformed schema 2 manifest blocks cleanly return invalid
        with GitRepo({"a.py": "x = 1\n", "README.md": "# Hi\n"}) as repo:
            c = parse_contract({"schema": 2, "task": {"id": "t", "title": "t"}, "claims": [{"id": "C1", "statement": "ok", "kind": "file_exists", "path": "a.py"}]})
            rep = repo.scan()
            ver = verify_contract(repo.root, c, rep)
            base = build_manifest(repo.root, c, rep, ver)

            for field_name in ("coverage", "policy", "test_evidence", "repository"):
                mutated = json.loads(json.dumps(base))
                mutated[field_name] = "bad"
                mutated["reproducible_digest"] = reproducible_digest(mutated)
                mutated["digest"] = manifest_digest(mutated)
                res = verify_manifest(repo.root, mutated)
                self.assertEqual(res["status"], "invalid")
                self.assertIn(field_name, " ".join(res["reasons"]))

            # Unsupported file types return unverified for AST/config claims cleanly
            c_unsup = parse_contract(
                {
                    "schema": 2,
                    "task": {"id": "u", "title": "u"},
                    "claims": [
                        {"id": "C1", "statement": "ast", "kind": "api_compatible", "path": "README.md"},
                        {"id": "C2", "statement": "cfg", "kind": "config_changed", "path": "README.md", "key": "a.b"},
                    ],
                }
            )
            self.assertEqual(verify_contract(repo.root, c_unsup, rep).verdict, "unverified")


if __name__ == "__main__":
    unittest.main()
