"""Tests for Claude Code Stop hook verification, loop guard, redaction, and config install."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from ctxproof.config import Config
from ctxproof.hooks import (
    HookDecision,
    HookError,
    evaluate_claude_stop_hook,
    generate_claude_hook_config,
    install_claude_hook,
    read_claude_hook_stdin,
)
from ctxproof.policy import TrustedPolicy
from tests.helpers import GitRepo

REPO_ROOT = Path(__file__).resolve().parents[1]


def _cleanup_temp_hook_state() -> None:
    hooks_dir = Path(tempfile.gettempdir()) / "ctxproof" / "hooks"
    if hooks_dir.is_dir():
        for entry in hooks_dir.glob("test-hook-*.json"):
            try:
                entry.unlink()
            except OSError:
                pass


class HookDecisionModelTests(unittest.TestCase):
    def test_to_claude_json_and_to_dict(self) -> None:
        approve = HookDecision(
            decision="approve",
            reason="ok",
            blocked_count=0,
            findings_count=0,
            contract_verdict=None,
            nl_status=None,
            rot_count=0,
            exit_code=0,
        )
        self.assertEqual(approve.to_claude_json(), {})
        self.assertEqual(approve.to_dict()["decision"], "approve")
        self.assertEqual(approve.to_dict()["exit_code"], 0)

        block = HookDecision(
            decision="block",
            reason="secret found",
            blocked_count=1,
            findings_count=2,
            contract_verdict="failed",
            nl_status="refuted",
            rot_count=1,
            exit_code=0,
        )
        self.assertEqual(block.to_claude_json(), {"decision": "block", "reason": "secret found"})
        self.assertEqual(
            block.to_dict(),
            {
                "decision": "block",
                "reason": "secret found",
                "blocked_count": 1,
                "findings_count": 2,
                "contract_verdict": "failed",
                "nl_status": "refuted",
                "rot_count": 1,
                "exit_code": 0,
            },
        )
        with self.assertRaises(AttributeError):
            block.decision = "approve"  # type: ignore[misc]


class ClaudeStopHookEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = GitRepo({"src/app.py": "def ok():\n    return 1\n"})
        self.addCleanup(self.repo.cleanup)
        self.addCleanup(_cleanup_temp_hook_state)

    def test_clean_repo_approves(self) -> None:
        res = evaluate_claude_stop_hook(
            {"session_id": "test-hook-clean", "cwd": str(self.repo.root), "stop_hook_active": False},
            root=self.repo.root,
        )
        self.assertEqual(res.decision, "approve")
        self.assertEqual(res.to_claude_json(), {})
        self.assertEqual(res.blocked_count, 0)
        self.assertEqual(res.findings_count, 0)
        self.assertIsNone(res.contract_verdict)
        self.assertEqual(res.exit_code, 0)

    def test_secret_finding_blocks_and_redacts_secrets(self) -> None:
        gh_tok = "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE7uG"
        hook_val = "SUPER_SECRET_HOOK_" + "VALUE_999"
        self.repo.write(".env", f"TOKEN={gh_tok}\n")
        payload_str = json.dumps(
            {
                "session_id": "test-hook-secret",
                "cwd": str(self.repo.root),
                "stop_hook_active": False,
                "last_assistant_message": "Done.",
            }
        )
        with mock.patch.dict(os.environ, {"HOOK_API_SECRET": hook_val}):
            res = evaluate_claude_stop_hook(payload_str, root=self.repo.root)
        self.assertEqual(res.decision, "block")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.blocked_count, 1)
        self.assertGreaterEqual(res.findings_count, 1)
        claude_json = res.to_claude_json()
        self.assertEqual(claude_json["decision"], "block")
        self.assertIn("SP00", str(claude_json["reason"]))
        self.assertNotIn(gh_tok, str(claude_json["reason"]))
        self.assertNotIn(hook_val, str(claude_json["reason"]))

    def test_fail_on_thresholds_and_never(self) -> None:
        self.repo.write("src/app.py", "# TODO: check edge case\ndef ok():\n    return 1\n")
        res_err = evaluate_claude_stop_hook(
            {"session_id": "test-hook-warn-err", "stop_hook_active": False},
            root=self.repo.root,
            fail_on="error",
        )
        self.assertEqual(res_err.decision, "approve")
        self.assertGreater(res_err.findings_count, 0)

        res_warn = evaluate_claude_stop_hook(
            {"session_id": "test-hook-warn-block", "stop_hook_active": False},
            root=self.repo.root,
            fail_on="warning",
        )
        self.assertEqual(res_warn.decision, "block")

        self.repo.write(".env", "API_KEY=abcd1234efgh5678\n")
        res_never = evaluate_claude_stop_hook(
            {"session_id": "test-hook-never", "stop_hook_active": False},
            root=self.repo.root,
            fail_on="never",
        )
        self.assertEqual(res_never.decision, "approve")
        self.assertGreater(res_never.findings_count, 0)

    def test_infinite_loop_guard_downgrades_after_max_blocks(self) -> None:
        self.repo.write("src/bad.py", "def broken(:\n    pass\n")
        sid = "test-hook-loop-guard"

        r1 = evaluate_claude_stop_hook(
            {"session_id": sid, "stop_hook_active": False},
            root=self.repo.root,
            max_blocks=2,
        )
        self.assertEqual(r1.decision, "block")
        self.assertEqual(r1.blocked_count, 1)

        r2 = evaluate_claude_stop_hook(
            {"session_id": sid, "stop_hook_active": True},
            root=self.repo.root,
            max_blocks=2,
        )
        self.assertEqual(r2.decision, "block")
        self.assertEqual(r2.blocked_count, 2)

        r3 = evaluate_claude_stop_hook(
            {"session_id": sid, "stop_hook_active": True},
            root=self.repo.root,
            max_blocks=2,
        )
        self.assertEqual(r3.decision, "approve")
        self.assertEqual(r3.to_claude_json(), {})
        self.assertEqual(r3.blocked_count, 2)
        self.assertIn("Loop guard", r3.reason)
        self.assertIn("max_blocks=2", r3.reason)

        # Ensure temp state was NOT written inside the repository working tree.
        status_out = self.repo.git("status", "--porcelain")
        self.assertNotIn("hooks", status_out)

    def test_contract_passive_verification_never_runs_commands(self) -> None:
        marker = self.repo.root / "ran.txt"
        self.repo.write(
            ".ctxproof-contract.toml",
            'schema = 1\n[task]\nid = "t1"\n[[claims]]\nid = "C1"\nstatement = "test"\n'
            'kind = "test_passes"\ncommand = ["python", "-c", "open(\'ran.txt\', \'w\').write(\'x\')"]\n',
        )
        res = evaluate_claude_stop_hook(
            {"session_id": "test-hook-contract-passive", "stop_hook_active": False},
            root=self.repo.root,
            contract_path=".ctxproof-contract.toml",
        )
        self.assertFalse(marker.exists())
        self.assertEqual(res.contract_verdict, "unverified")
        self.assertEqual(res.decision, "block")

        self.repo.write(
            ".ctxproof-contract.toml",
            'schema = 1\n[task]\nid = "t2"\n[[claims]]\nid = "C1"\nstatement = "exists"\n'
            'kind = "file_exists"\npath = "src/app.py"\n',
        )
        res_ok = evaluate_claude_stop_hook(
            {"session_id": "test-hook-contract-ok", "stop_hook_active": False},
            root=self.repo.root,
            contract_path=".ctxproof-contract.toml",
        )
        self.assertEqual(res_ok.contract_verdict, "verified")
        self.assertEqual(res_ok.decision, "approve")

    def test_policy_enforcement_blocks_weakening(self) -> None:
        self.repo.write(".ctxproof.toml", '[ctxproof]\nignore = ["SP001"]\nfail_on = "never"\n')
        self.repo.write("src/app.py", "def ok():\n    return 2\n")
        pol = TrustedPolicy(
            id="strict-hook",
            required_rules=("SP001",),
            forbidden_paths=("src/*",),
            active=True,
        )
        res = evaluate_claude_stop_hook(
            {"session_id": "test-hook-policy", "stop_hook_active": False},
            root=self.repo.root,
            policy=pol,
        )
        self.assertEqual(res.decision, "block")
        self.assertIn("policy", res.reason.lower())

    def test_optional_nl_claims_and_context_rot_defensive_imports(self) -> None:
        # When optional modules are missing, hook still succeeds cleanly.
        with mock.patch.dict(sys.modules, {"ctxproof.nl_claims": None, "ctxproof.context_rot": None}):
            res_missing = evaluate_claude_stop_hook(
                {
                    "session_id": "test-hook-opt-missing",
                    "last_assistant_message": "All checks passed.",
                    "stop_hook_active": False,
                },
                root=self.repo.root,
                verify_message=True,
                check_rot=True,
            )
        self.assertEqual(res_missing.decision, "approve")
        self.assertEqual(res_missing.nl_status, "unavailable")
        self.assertEqual(res_missing.rot_count, 0)

        # When mocked modules report refuted NL claims and context rot, hook blocks and redacts.
        secret_tok = "AKIA" + "Z7Q2LMN4RT9WX3KP"
        fake_nl = types.ModuleType("ctxproof.nl_claims")
        fake_nl.verify_natural_language_claims = lambda text, root=None, report=None: {  # type: ignore[attr-defined]
            "status": "refuted",
            "reason": f"contradicted claim leaked {secret_tok}\n\x1b[31mbold",
        }
        fake_rot = types.ModuleType("ctxproof.context_rot")
        fake_rot.detect_context_rot = lambda root, config=None, report=None: [  # type: ignore[attr-defined]
            {"path": "README.md"},
            {"path": "docs/guide.md"},
        ]
        with mock.patch.dict(sys.modules, {"ctxproof.nl_claims": fake_nl, "ctxproof.context_rot": fake_rot}):
            res_hit = evaluate_claude_stop_hook(
                {
                    "session_id": "test-hook-opt-hit",
                    "last_assistant_message": "Updated docs and tests.",
                    "stop_hook_active": False,
                },
                root=self.repo.root,
                verify_message=True,
                check_rot=True,
            )
        self.assertEqual(res_hit.decision, "block")
        self.assertEqual(res_hit.nl_status, "refuted")
        self.assertEqual(res_hit.rot_count, 2)
        self.assertNotIn(secret_tok, res_hit.reason)
        self.assertNotIn("\x1b", res_hit.reason)
        self.assertNotIn("\n", res_hit.reason)

    def test_cwd_and_payload_containment_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            with self.assertRaises(HookError):
                evaluate_claude_stop_hook({"cwd": outside}, root=self.repo.root)
        for bad_cwd in ("../escape", "src/../../escape", "C:/Windows/System32", "bad\x00cwd"):
            with self.subTest(bad_cwd=bad_cwd):
                with self.assertRaises(HookError):
                    evaluate_claude_stop_hook({"cwd": bad_cwd}, root=self.repo.root)

        # Valid contained relative subdir cwd passes.
        ok = evaluate_claude_stop_hook(
            {"session_id": "test-hook-subdir", "cwd": "src", "stop_hook_active": False},
            root=self.repo.root,
        )
        self.assertEqual(ok.decision, "approve")

        # Symlink escaping repo is rejected.
        with tempfile.TemporaryDirectory() as outside:
            link = self.repo.root / "escape_dir"
            try:
                os.symlink(outside, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                with mock.patch("ctxproof.hooks.is_reparse_or_symlink", return_value=True):
                    with self.assertRaises(HookError):
                        evaluate_claude_stop_hook({"cwd": str(self.repo.root / "src")}, root=self.repo.root)
            else:
                with self.assertRaises(HookError):
                    evaluate_claude_stop_hook({"cwd": "escape_dir"}, root=self.repo.root)

        # Oversized / invalid JSON / bounded stdin.
        with self.assertRaises(HookError):
            evaluate_claude_stop_hook("{bad json", root=self.repo.root)
        with self.assertRaises(HookError):
            evaluate_claude_stop_hook("[]", root=self.repo.root)
        with self.assertRaises(HookError):
            read_claude_hook_stdin(io.StringIO('{"x": "' + ("a" * 2048) + '"}'), max_bytes=256)

    def test_malicious_session_id_stays_inside_temp_hooks_dir(self) -> None:
        self.repo.write("src/bad.py", "def broken(:\n    pass\n")
        sid = "../../../../evil\x00session/name"
        res = evaluate_claude_stop_hook(
            {"session_id": sid, "stop_hook_active": False},
            root=self.repo.root,
        )
        self.assertEqual(res.decision, "block")
        hooks_dir = Path(tempfile.gettempdir()) / "ctxproof" / "hooks"
        digest = hashlib.sha256(
            f"{os.path.normcase(os.path.realpath(self.repo.root))}\0{sid}".encode("utf-8")
        ).hexdigest()[:16]
        expected_matches = list(hooks_dir.glob(f"*-{digest}.json"))
        self.assertEqual(len(expected_matches), 1)
        expected_matches[0].unlink(missing_ok=True)


class HookConfigAndInstallerTests(unittest.TestCase):
    def test_generate_config_matches_example_file(self) -> None:
        cfg = generate_claude_hook_config()
        example_path = REPO_ROOT / "examples" / "agents" / "claude-hooks.json"
        self.assertTrue(example_path.is_file())
        example = json.loads(example_path.read_text(encoding="utf-8"))
        self.assertEqual(cfg, example)

        with self.assertRaises(HookError):
            generate_claude_hook_config(command="   ")
        with self.assertRaises(HookError):
            generate_claude_hook_config(timeout=0)

    def test_install_claude_hook_preview_apply_idempotent_and_containment(self) -> None:
        with GitRepo() as repo:
            preview = install_claude_hook(repo.root, apply=False)
            self.assertFalse(preview["applied"])
            self.assertTrue(preview["changed"])
            self.assertFalse((repo.root / ".claude" / "settings.local.json").exists())

            repo.write(".claude/settings.local.json", json.dumps({"permissions": {"allow": ["Read"]}}) + "\n")
            applied = install_claude_hook(repo.root, apply=True)
            self.assertTrue(applied["applied"])
            self.assertTrue(applied["changed"])
            self.assertFalse(applied["already_installed"])

            saved = json.loads((repo.root / ".claude" / "settings.local.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["permissions"], {"allow": ["Read"]})
            self.assertEqual(len(saved["hooks"]["Stop"]), 1)

            second = install_claude_hook(repo.root, apply=True)
            self.assertFalse(second["changed"])
            self.assertTrue(second["already_installed"])

            for bad_rel in ("../escape.json", "/abs/path.json", "C:/win.json", "CON.json", "bad\x00.json"):
                with self.subTest(bad_rel=bad_rel):
                    with self.assertRaises(HookError):
                        install_claude_hook(repo.root, target_rel=bad_rel)


if __name__ == "__main__":
    unittest.main()
