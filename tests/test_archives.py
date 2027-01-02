"""Tests for archive security guards, offline verification bundles, and Stage B hardening."""

from __future__ import annotations

import json
import math
import stat
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

from ctxproof.archives import (
    ArchiveSecurityError,
    create_verification_bundle,
    safe_extract_zip,
    validate_zip_archive,
    verify_verification_bundle,
)
from ctxproof.agent import load_contract, parse_contract, verify_contract
from ctxproof.config import Config
from ctxproof.evidence import build_manifest, verify_manifest
from ctxproof.policy import PolicyError, evaluate_policy, load_policy, parse_policy
from ctxproof.signing import (
    SigningError,
    canonical_json_bytes,
    compute_key_fingerprint,
    crypto_available,
    generate_ed25519_keypair,
    load_trust_store,
    sign_manifest_payload,
    sign_policy_payload,
    verify_policy_signature,
    write_detached_policy_signature,
)
from ctxproof.test_evidence import parse_junit_xml_report, parse_tap_report
from tests.helpers import GitRepo


class ArchiveSecurityTests(unittest.TestCase):
    def test_zip_slip_traversal_absolute_and_symlink_entries_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slip_zip = root / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../evil.txt", "pwned")
            with self.assertRaises(ArchiveSecurityError):
                validate_zip_archive(slip_zip)
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_zip(slip_zip, root / "out")

            sym_zip = root / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")
            with self.assertRaises(ArchiveSecurityError):
                validate_zip_archive(sym_zip)

    def test_zip_bomb_compression_ratio_and_duplicate_entries_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bomb_zip = root / "bomb.zip"
            payload = b"A" * 200_000
            with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", payload)
            with self.assertRaises(ArchiveSecurityError):
                validate_zip_archive(bomb_zip, max_compression_ratio=5.0)

            dup_zip = root / "dup.zip"
            with zipfile.ZipFile(dup_zip, "w") as zf:
                zf.writestr("a.txt", "one")
                zf.writestr("a.txt", "two")
            with self.assertRaises(ArchiveSecurityError):
                validate_zip_archive(dup_zip)

            empty_name_zip = root / "empty-name.zip"
            with zipfile.ZipFile(empty_name_zip, "w") as zf:
                info = zipfile.ZipInfo("")
                zf.writestr(info, "payload")
            with self.assertRaises(ArchiveSecurityError):
                validate_zip_archive(empty_name_zip)


class VerificationBundleAndCryptoTests(unittest.TestCase):
    def test_bundle_roundtrip_and_tamper_detection(self) -> None:
        with GitRepo({"src/app.py": "def run():\n    return 1\n", "tests/test_app.py": "def test_run():\n    assert True\n"}) as repo:
            repo.write("src/app.py", "def run():\n    return 2\n")
            report = repo.scan()
            contract_path = repo.root / ".ctxproof-contract.toml"
            contract_path.write_text(
                'schema = 1\n[task]\nid = "b1"\ntitle = "Update"\n'
                '[[claims]]\nid = "C1"\nstatement = "app changed"\nkind = "file_changed"\npath = "src/app.py"\n'
                '[[claims]]\nid = "C2"\nstatement = "optional doc"\nkind = "docs_updated"\nrequired = false\n',
                encoding="utf-8",
            )
            contract = load_contract(contract_path)
            ver = verify_contract(repo.root, contract, report, run_checks=False)
            self.assertEqual(ver.verdict, "verified")
            self.assertEqual(ver.effective_state, "PARTIALLY_VERIFIED")
            manifest = build_manifest(repo.root, contract, report, ver, timestamp_utc="2026-01-01T00:00:00Z")
            manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

            with tempfile.TemporaryDirectory() as out_dir:
                out_root = Path(out_dir)
                sig_bytes = None
                trust_path = None
                if crypto_available():
                    keys = generate_ed25519_keypair(out_root / "priv.pem", out_root / "pub.pem", repo_root=repo.root)
                    self.assertTrue(keys["key_fingerprint"].startswith("sha256:"))
                    sig = sign_manifest_payload(manifest, out_root / "priv.pem", signer="ci@example.org", repo_root=repo.root)
                    sig_bytes = (json.dumps({"schema": 1, "signatures": [sig]}) + "\n").encode("utf-8")
                    trust_path = out_root / "trust.json"
                    trust_path.write_text(
                        json.dumps(
                            {
                                "schema": 1,
                                "trusted_keys": [
                                    {"key_id": keys["key_id"], "signer": "ci@example.org", "public_key_pem": sig["public_key_pem"]}
                                ],
                                "revoked_keys": [],
                            }
                        ),
                        encoding="utf-8",
                    )

                bundle_path = out_root / "proof.ctxproof.zip"
                create_verification_bundle(
                    bundle_path,
                    manifest_bytes=manifest_bytes,
                    detached_sig_bytes=sig_bytes,
                )
                ts_data = load_trust_store(trust_path) if trust_path else None
                res = verify_verification_bundle(bundle_path, trust_store=ts_data, require_signature=bool(trust_path))
                self.assertTrue(res["valid"], res)
                self.assertEqual(res["verdict"], "verified")

                # Tamper bundle manifest
                tampered_zip = out_root / "tampered.zip"
                with zipfile.ZipFile(bundle_path, "r") as zf_in, zipfile.ZipFile(tampered_zip, "w") as zf_out:
                    for name in zf_in.namelist():
                        data = zf_in.read(name)
                        if name == "manifest.json":
                            data = data.replace(b'"b1"', b'"b2"')
                        zf_out.writestr(name, data)
                bad_res = verify_verification_bundle(tampered_zip, trust_store=ts_data)
                self.assertFalse(bad_res["valid"])

    def test_canonical_json_rejects_nan(self) -> None:
        with self.assertRaises(SigningError):
            canonical_json_bytes({"bad": math.nan})


class StageBPolicyAndTestEvidenceTests(unittest.TestCase):
    def test_all_example_policies_parse_and_inheritance_rejects_weakening(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        pol_dir = repo_root / "examples" / "policies"
        toml_files = sorted(pol_dir.glob("*.toml"))
        self.assertEqual(len(toml_files), 6)
        for path in toml_files:
            loaded = load_policy(path, allow_in_repo=True)
            self.assertTrue(loaded.active)

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            base_p = troot / "base.toml"
            base_p.write_text(
                'schema = 1\n[policy]\nid = "org-base"\nfail_on = "warning"\nallow_execution = false\nrequire_signature = true\nmax_files = 10\n',
                encoding="utf-8",
            )
            good_child = troot / "child-ok.toml"
            good_child.write_text(
                'schema = 1\n[policy]\nid = "team"\nextends = "base.toml"\nmax_files = 5\n',
                encoding="utf-8",
            )
            merged = load_policy(good_child)
            self.assertEqual(merged.fail_on, "warning")
            self.assertTrue(merged.require_signature)
            self.assertEqual(merged.max_files, 5)

            bad_child = troot / "child-weak.toml"
            bad_child.write_text(
                'schema = 1\n[policy]\nid = "weak"\nextends = "base.toml"\nrequire_signature = false\n',
                encoding="utf-8",
            )
            with self.assertRaises(PolicyError):
                load_policy(bad_child)

            bad_exec = troot / "child-exec.toml"
            bad_exec.write_text(
                'schema = 1\n[policy]\nid = "exec"\nextends = "base.toml"\nallow_execution = true\n',
                encoding="utf-8",
            )
            with self.assertRaises(PolicyError):
                load_policy(bad_exec)

    def test_blocked_packages_and_signed_policy(self) -> None:
        pol = parse_policy(
            {
                "schema": 1,
                "policy": {
                    "id": "deps",
                    "blocked_packages": ["evil-pkg"],
                    "allowed_package_sources": ["https://pypi.org/"],
                },
            }
        )
        with GitRepo({"requirements.txt": "requests==2.32.0\n"}) as repo:
            repo.write(
                "requirements.txt",
                "requests==2.32.0\nevil-pkg @ https://untrusted.example/evil.whl\n",
            )
            report = repo.scan()
            ev = evaluate_policy(pol, report=report)
            self.assertFalse(ev.passed)
            codes = {v.code for v in ev.violations}
            self.assertIn("POL_BLOCKED_PACKAGE", codes)
            self.assertIn("POL_DISALLOWED_PACKAGE_SOURCE", codes)

        if crypto_available():
            with tempfile.TemporaryDirectory() as tmp:
                troot = Path(tmp)
                pol_file = troot / "signed-policy.toml"
                pol_bytes = b'schema = 1\n[policy]\nid = "signed"\nrequire_policy_signature = true\n'
                pol_file.write_bytes(pol_bytes)
                keys = generate_ed25519_keypair(troot / "priv.pem", troot / "pub.pem")
                env = sign_policy_payload(pol_bytes, troot / "priv.pem", signer="sec-team")
                write_detached_policy_signature(pol_file, env)
                loaded = load_policy(pol_file, public_key_pem=(troot / "pub.pem").read_bytes())
                self.assertTrue(loaded.signature_verified)
                sig_status = verify_policy_signature(pol_bytes + b"#tamper", env, public_key_pem=(troot / "pub.pem").read_bytes())
                self.assertEqual(sig_status["authenticity"], "invalid_signature")

                unsigned_pol = troot / "unsigned-req.toml"
                unsigned_pol.write_bytes(pol_bytes)
                with self.assertRaises(PolicyError):
                    load_policy(unsigned_pol, public_key_pem=(troot / "pub.pem").read_bytes())

    def test_fabricated_and_conflicting_test_reports_detected(self) -> None:
        xml_conflict = (
            '<testsuite tests="1" failures="0" errors="0" skipped="0">'
            '<testcase classname="a" name="test_x"/>'
            '<testcase classname="a" name="test_x"><failure message="boom"/></testcase>'
            "</testsuite>"
        )
        parsed = parse_junit_xml_report(xml_conflict)
        self.assertTrue(parsed["attribute_mismatch"])
        self.assertIn("a.test_x", parsed["conflicting_cases"])

        tap_bad = "1..2\nok 1 - same\nnot ok 2 - same\n"
        t_parsed = parse_tap_report(tap_bad)
        assert t_parsed is not None
        self.assertIn("same", t_parsed["conflicting_cases"])

    def test_manifest_v2_rejects_contradictory_claim_verdict(self) -> None:
        with GitRepo({"src/app.py": "def a(): return 1\n", "tests/test_app.py": "def test_a(): assert 1 == 1\n"}) as repo:
            repo.write("src/app.py", "def a(): return 2\n")
            report = repo.scan()
            c = parse_contract(
                tomllib.loads('schema = 1\n[task]\nid="x"\ntitle="x"\n[[claims]]\nid="C1"\nstatement="f"\nkind="file_changed"\npath="src/app.py"\n')
            )
            v = verify_contract(repo.root, c, report)
            manifest = build_manifest(repo.root, c, report, v)
            self.assertEqual(manifest["verification"]["verification_state"], "VERIFIED")
            manifest["verification"]["claims"][0]["status"] = "refuted"
            status = verify_manifest(repo.root, manifest)
            self.assertFalse(status["integrity_ok"])


if __name__ == "__main__":
    unittest.main()
