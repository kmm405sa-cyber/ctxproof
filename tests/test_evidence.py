"""Tests for state-bound, content-addressed evidence manifests."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from ctxproof import __version__
from ctxproof.agent import load_contract, parse_contract, verify_contract
from ctxproof.evidence import (
    EVIDENCE_ENGINE_VERSION,
    EVIDENCE_KIND,
    EvidenceError,
    build_manifest,
    compute_state,
    diff_digest,
    load_manifest,
    manifest_digest,
    normalize_manifest_path,
    reproducible_digest,
    verify_manifest,
    worktree_digest,
    write_manifest,
)
from tests.helpers import GitRepo, invoke

DOC_CONTRACT = (
    'schema = 1\n[task]\nid = "docs-task"\ntitle = "Docs change"\n'
    '[[claims]]\nid = "C1"\nstatement = "README updated"\nkind = "docs_updated"\n'
    'path = "README.md"\n'
)


def _contract_toml(*, with_command: bool = False) -> str:
    text = DOC_CONTRACT
    if with_command:
        command = [sys.executable, "-c", "print('EVIDENCE_' + 'LEAK'); raise SystemExit(0)"]
        command_toml = "[" + ", ".join(json.dumps(part) for part in command) + "]"
        text += (
            '[[claims]]\nid = "C2"\nstatement = "checks pass"\nkind = "test_passes"\n'
            f"command = {command_toml}\n"
        )
    return text


def _updated_readme(repo: GitRepo) -> None:
    repo.write(
        "README.md",
        "# Test Repository\n\nSee the [guide](docs/guide.md).\n\nEvidence test change.\n",
    )


class DigestTests(unittest.TestCase):
    def test_manifest_digest_is_canonical_and_ignores_digest_field(self) -> None:
        first = {"b": 2, "a": {"y": 1, "x": 2}}
        second = {"a": {"x": 2, "y": 1}, "b": 2, "digest": "sha256:whatever"}
        self.assertEqual(manifest_digest(first), manifest_digest(second))
        self.assertTrue(manifest_digest(first).startswith("sha256:"))
        self.assertEqual(len(manifest_digest(first)), 7 + 64)
        self.assertNotEqual(manifest_digest(first), manifest_digest({"a": 1}))

    def test_worktree_digest_detects_content_type_and_presence_changes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-evidence-") as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("one\n", encoding="utf-8")
            (root / "b.txt").write_text("two\n", encoding="utf-8")
            entries = ["a.txt", "b.txt", "missing.txt"]
            first = worktree_digest(root, entries)
            self.assertEqual(len(first), 64)
            self.assertEqual(first, worktree_digest(root, list(reversed(entries))))
            self.assertEqual(first, worktree_digest(root, [*entries, "a.txt"]))

            (root / "a.txt").write_text("changed\n", encoding="utf-8")
            self.assertNotEqual(worktree_digest(root, entries), first)

            (root / "a.txt").write_text("one\n", encoding="utf-8")
            self.assertEqual(worktree_digest(root, entries), first)
            (root / "extra.txt").write_text("new\n", encoding="utf-8")
            self.assertNotEqual(worktree_digest(root, [*entries, "extra.txt"]), first)

    def test_worktree_digest_marks_invalid_paths_instead_of_reading_them(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-evidence-") as tmp:
            root = Path(tmp)
            outside = Path(tmp).parent / (Path(tmp).name + "-outside.txt")
            outside.write_text("outside secret", encoding="utf-8")
            try:
                before = worktree_digest(root, ["../" + outside.name])
                outside.write_text("outside secret changed", encoding="utf-8")
                after = worktree_digest(root, ["../" + outside.name])
                self.assertEqual(before, after)
            finally:
                outside.unlink(missing_ok=True)

    def test_worktree_digest_does_not_follow_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctxproof-evidence-") as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            outside = base / "outside.txt"
            outside.write_text("first", encoding="utf-8")
            link = root / "link.txt"
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError):
                raise unittest.SkipTest("symlink creation is not permitted on this platform")
            before = worktree_digest(root, ["link.txt"])
            outside.write_text("second", encoding="utf-8")
            after = worktree_digest(root, ["link.txt"])
            self.assertEqual(before, after)

    def test_normalize_manifest_path(self) -> None:
        self.assertEqual(normalize_manifest_path("./.ctxproof/evidence.json"), ".ctxproof/evidence.json")
        for bad in ("", "../out.json", "/tmp/out.json", "C:/out.json", "a/../../b.json"):
            with self.subTest(bad=bad):
                with self.assertRaises(EvidenceError):
                    normalize_manifest_path(bad)


class ManifestIntegrationTests(unittest.TestCase):
    def test_build_and_verify_manifest_directly(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            contract_path = repo.root / ".ctxproof-contract.toml"
            contract = load_contract(contract_path)
            report = repo.scan(extra_excludes=(".ctxproof/evidence.json",))
            verification = verify_contract(repo.root, contract, report)
            self.assertEqual(verification.verdict, "verified")
            manifest = build_manifest(
                repo.root,
                contract,
                report,
                verification,
                evidence_path=".ctxproof/evidence.json",
            )
            self.assertEqual(manifest["schema"], 2)
            self.assertEqual(manifest["kind"], EVIDENCE_KIND)
            self.assertEqual(
                manifest["tool"],
                {"name": "ctxproof", "version": __version__, "engine_version": EVIDENCE_ENGINE_VERSION},
            )
            self.assertEqual(manifest["verdict"], "verified")
            self.assertEqual(manifest["reproducible_digest"], reproducible_digest(manifest))
            state = manifest["state"]
            self.assertEqual(state["head"], repo.git("rev-parse", "HEAD").strip())
            self.assertRegex(state["worktree_digest"], r"^[0-9a-f]{64}$")
            self.assertEqual(state["diff_mode"], "worktree")
            self.assertRegex(state["diff_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(manifest["contract"]["id"], "docs-task")
            self.assertEqual(manifest["contract"]["sha256"], contract.sha256)
            self.assertEqual(manifest["contract"]["path"], ".ctxproof-contract.toml")
            self.assertEqual(manifest["scan"]["result"], report.result)
            self.assertTrue(str(manifest["digest"]).startswith("sha256:"))
            self.assertEqual(manifest["digest"], manifest_digest(manifest))

            write_manifest(repo.root, ".ctxproof/evidence.json", manifest)
            loaded = load_manifest(repo.root, ".ctxproof/evidence.json")
            valid = verify_manifest(
                repo.root, loaded, manifest_path=".ctxproof/evidence.json"
            )
            self.assertEqual(valid["status"], "valid")
            self.assertTrue(valid["integrity_ok"])
            self.assertTrue(valid["state_matches"])
            self.assertEqual(valid["verdict"], "verified")
            self.assertEqual(valid["reasons"], [])

            # Without excluding the manifest itself the state no longer matches.
            naive = verify_manifest(repo.root, loaded)
            self.assertEqual(naive["status"], "stale")

    def test_tampering_and_state_drift_classification(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            contract_path = repo.root / ".ctxproof-contract.toml"
            contract = load_contract(contract_path)
            report = repo.scan(extra_excludes=(".ctxproof/evidence.json",))
            manifest = build_manifest(
                repo.root,
                contract,
                report,
                verify_contract(repo.root, contract, report),
                evidence_path=".ctxproof/evidence.json",
            )
            write_manifest(repo.root, ".ctxproof/evidence.json", manifest)
            loaded = load_manifest(repo.root, ".ctxproof/evidence.json")
            kwargs = {"manifest_path": ".ctxproof/evidence.json"}

            # Tampered field without digest update -> invalid.
            tampered = json.loads(json.dumps(loaded))
            tampered["scan"]["score"] = 100
            tampered["verdict"] = "failed"
            result = verify_manifest(repo.root, tampered, **kwargs)
            self.assertEqual(result["status"], "invalid")
            self.assertFalse(result["integrity_ok"])
            self.assertIn("digest does not match", " ".join(result["reasons"]))

            # Wrong kind or schema -> invalid.
            wrong_kind = {**loaded, "kind": "other", "digest": manifest_digest({**loaded, "kind": "other"})}
            self.assertEqual(verify_manifest(repo.root, wrong_kind, **kwargs)["status"], "invalid")
            wrong_schema = {**loaded, "schema": 99}
            wrong_schema["digest"] = manifest_digest(wrong_schema)
            self.assertEqual(verify_manifest(repo.root, wrong_schema, **kwargs)["status"], "invalid")

            # Legacy schema 1 manifests remain verifiable cleanly for local integrity.
            v1_manifest = build_manifest(
                repo.root,
                contract,
                report,
                verify_contract(repo.root, contract, report),
                evidence_path=".ctxproof/evidence.json",
                schema=1,
            )
            v1_result = verify_manifest(repo.root, v1_manifest, **kwargs)
            self.assertEqual(v1_result["status"], "valid")
            self.assertTrue(v1_result["legacy_schema"])
            bad_digest = {**loaded, "digest": "md5:1234"}
            self.assertEqual(verify_manifest(repo.root, bad_digest, **kwargs)["status"], "invalid")

            # Re-digested but structurally invalid manifests are still invalid.
            for mutate, expected in (
                (lambda m: m.__setitem__("verdict", "trust-me"), "verdict"),
                (lambda m: m.pop("state"), "state block"),
                (lambda m: m.pop("contract"), "contract block"),
                (lambda m: m.__setitem__("state", "nope"), "state block"),
            ):
                broken = json.loads(json.dumps(loaded))
                mutate(broken)
                broken["digest"] = manifest_digest(broken)
                outcome = verify_manifest(repo.root, broken, **kwargs)
                self.assertEqual(outcome["status"], "invalid")
                self.assertIn(expected, " ".join(outcome["reasons"]))

            # Worktree content change -> stale (integrity unaffected).
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT + "\n# unchanged claims\n")
            stale = verify_manifest(repo.root, loaded, **kwargs)
            self.assertEqual(stale["status"], "stale")
            self.assertTrue(stale["integrity_ok"])
            self.assertFalse(stale["state_matches"])
            reasons = " ".join(stale["reasons"])
            self.assertIn("repository content changed", reasons)
            self.assertIn("contract file changed", reasons)

            # Restore the contract, then delete it: recorded contract missing -> stale.
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            repo.remove(".ctxproof-contract.toml")
            missing_contract = verify_manifest(repo.root, loaded, **kwargs)
            self.assertEqual(missing_contract["status"], "stale")
            self.assertIn("contract file recorded in evidence is missing", " ".join(missing_contract["reasons"]))

            # A different --contract override is reported as changed.
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            other = repo.root / "other-contract.toml"
            other.write_text(DOC_CONTRACT + "\n", encoding="utf-8")
            override = verify_manifest(repo.root, loaded, contract_path=other, **kwargs)
            self.assertEqual(override["status"], "stale")
            self.assertIn("contract file changed", " ".join(override["reasons"]))
            other.unlink()

            # Empty commit changes HEAD without touching content.
            repo.git("commit", "-q", "--allow-empty", "-m", "empty")
            head_only = verify_manifest(repo.root, loaded, **kwargs)
            self.assertEqual(head_only["status"], "stale")
            self.assertIn("HEAD changed", " ".join(head_only["reasons"]))
            self.assertNotIn("repository content changed", " ".join(head_only["reasons"]))

    def test_diff_digest_changes_with_change_content(self) -> None:
        with GitRepo() as repo:
            repo.write("src/a.py", "x = 1\n")
            first = diff_digest(repo.scan().changes)
            repo.write("src/a.py", "x = 2\n")
            second = diff_digest(repo.scan().changes)
            self.assertNotEqual(first, second)
            self.assertEqual(second, diff_digest(repo.scan().changes))

    def test_compute_state_records_head_and_counts(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n"}) as repo:
            report = repo.scan()
            state = compute_state(repo.root, report.changes)
            self.assertEqual(state["head"], repo.git("rev-parse", "HEAD").strip())
            self.assertEqual(state["diff_mode"], "worktree")
            self.assertGreaterEqual(state["files_considered"], 1)


class EvidenceCliTests(unittest.TestCase):
    def test_create_verify_and_deterministic_manifest(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            target = repo.root / ".ctxproof" / "evidence.json"

            code, out, err = invoke(["-C", str(repo.root), "evidence", "create"])
            self.assertEqual(code, 0, err)
            self.assertIn("ctxproof evidence written to .ctxproof/evidence.json", out)
            self.assertIn("Verdict     verified", out)
            self.assertTrue(target.is_file())
            first_bytes = target.read_bytes()

            # Creating again over an existing manifest is deterministic.
            code, out, err = invoke(["-C", str(repo.root), "evidence", "create"])
            self.assertEqual(code, 0, err)
            self.assertEqual(target.read_bytes(), first_bytes)

            code, out, err = invoke(["-C", str(repo.root), "evidence", "create", "--format", "json"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out), json.loads(first_bytes.decode("utf-8")))

            code, out, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 0, out + err)
            self.assertIn("Status      valid", out)
            self.assertIn("Verdict     verified", out)
            self.assertIn("Integrity   ok", out)
            self.assertIn("State       matches", out)

            code, out, err = invoke(
                ["-C", str(repo.root), "evidence", "verify", "--format", "json"]
            )
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertEqual(status["status"], "valid")
            self.assertEqual(status["verdict"], "verified")
            self.assertTrue(status["integrity_ok"])
            self.assertTrue(status["state_matches"])
            self.assertEqual(status["reasons"], [])

    def test_unverified_evidence_is_valid_but_exits_one(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n"}) as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", _contract_toml(with_command=True))
            code, out, err = invoke(["-C", str(repo.root), "evidence", "create", "--format", "json"])
            self.assertEqual(code, 0, err)
            manifest = json.loads(out)
            self.assertEqual(manifest["verdict"], "unverified")
            state = {claim["id"]: claim["status"] for claim in manifest["verification"]["claims"]}
            self.assertEqual(state, {"C1": "verified", "C2": "unverified"})
            self.assertNotIn("EVIDENCE_LEAK", out)

            code, out, err = invoke(["-C", str(repo.root), "evidence", "verify", "--format", "json"])
            self.assertEqual(code, 1)
            status = json.loads(out)
            self.assertEqual((status["status"], status["verdict"]), ("valid", "unverified"))

            code, out, err = invoke(
                ["-C", str(repo.root), "evidence", "create", "--run-checks", "--format", "json"]
            )
            self.assertEqual(code, 0, err)
            self.assertNotIn("EVIDENCE_LEAK", out + err)
            manifest = json.loads(out)
            self.assertEqual(manifest["verdict"], "verified")
            code, out, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 0, out + err)

            # Tamper with the verdict on disk: integrity fails and exit code is 2.
            manifest_path = repo.root / ".ctxproof" / "evidence.json"
            tampered = manifest_path.read_text(encoding="utf-8").replace(
                '"verdict": "verified"', '"verdict": "failed"', 1
            )
            manifest_path.write_text(tampered, encoding="utf-8", newline="\n")
            code, out, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("Status      invalid", out)
            self.assertIn("Integrity   failed", out)

    def test_stale_evidence_after_worktree_change(self) -> None:
        with GitRepo() as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            code, _, err = invoke(["-C", str(repo.root), "evidence", "create"])
            self.assertEqual(code, 0, err)
            _updated_readme(repo)
            repo.write("README.md", repo.root.joinpath("README.md").read_text(encoding="utf-8") + "More.\n")
            code, out, err = invoke(
                ["-C", str(repo.root), "evidence", "verify", "--format", "json"]
            )
            self.assertEqual(code, 2)
            status = json.loads(out)
            self.assertEqual(status["status"], "stale")
            self.assertTrue(status["integrity_ok"])
            self.assertFalse(status["state_matches"])
            self.assertIn("repository content changed", " ".join(status["reasons"]))

    def test_errors_and_path_restrictions(self) -> None:
        with GitRepo() as repo:
            code, _, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("evidence manifest not found", err)

            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            for bad_path in ("../outside.json", "/tmp/outside.json", "C:/outside.json"):
                with self.subTest(bad_path=bad_path):
                    code, _, err = invoke(
                        ["-C", str(repo.root), "evidence", "create", "-o", bad_path]
                    )
                    self.assertEqual(code, 2)
                    self.assertIn("evidence path", err)

            # A malformed manifest is an error (exit 2), not a traceback or a valid result.
            manifest_path = repo.root / ".ctxproof" / "evidence.json"
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text("{not json", encoding="utf-8")
            code, _, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("cannot read evidence manifest", err)

            manifest_path.write_text("[]", encoding="utf-8")
            code, _, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("must be a JSON object", err)

    def test_run_checks_that_mutate_state_prevent_manifest(self) -> None:
        with GitRepo() as repo:
            _updated_readme(repo)
            mutate = (
                "import pathlib; "
                "pathlib.Path('generated.txt').write_text('changed during check', encoding='utf-8'); "
                "raise SystemExit(0)"
            )
            command = [sys.executable, "-c", mutate]
            command_toml = "[" + ", ".join(json.dumps(part) for part in command) + "]"
            repo.write(
                ".ctxproof-contract.toml",
                DOC_CONTRACT
                + '[[claims]]\nid = "C2"\nstatement = "checks pass"\nkind = "test_passes"\n'
                + f"command = {command_toml}\n",
            )
            code, out, err = invoke(
                ["-C", str(repo.root), "evidence", "create", "--run-checks"]
            )
            self.assertEqual(code, 2)
            self.assertIn("repository state changed while --run-checks", err)
            self.assertFalse((repo.root / ".ctxproof" / "evidence.json").exists())
            self.assertTrue((repo.root / "generated.txt").exists())

    def test_tampered_verdict_is_not_echoed_in_status_output(self) -> None:
        with GitRepo() as repo:
            _updated_readme(repo)
            repo.write(".ctxproof-contract.toml", DOC_CONTRACT)
            code, _, err = invoke(["-C", str(repo.root), "evidence", "create"])
            self.assertEqual(code, 0, err)
            manifest_path = repo.root / ".ctxproof" / "evidence.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["verdict"] = "verified\x1b[31m\nFAKE"
            manifest_path.write_text(json.dumps(data), encoding="utf-8")
            code, out, err = invoke(["-C", str(repo.root), "evidence", "verify"])
            self.assertEqual(code, 2)
            self.assertIn("Status      invalid", out)
            self.assertNotIn("\x1b", out)
            self.assertNotIn("FAKE", out)
            self.assertIn("Verdict     None", out)
            status = verify_manifest(
                repo.root,
                data,
                manifest_path=".ctxproof/evidence.json",
            )
            self.assertEqual(status["status"], "invalid")
            self.assertIsNone(status["verdict"])


if __name__ == "__main__":
    unittest.main()
