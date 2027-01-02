"""Tests for optional Ed25519 signing, trust stores, key rotation, and revocation."""

from __future__ import annotations

import base64
import datetime as _dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof.agent import parse_contract, verify_contract
from ctxproof.evidence import build_manifest, load_manifest, verify_manifest, write_manifest
from ctxproof.signing import (
    SigningError,
    compute_key_id,
    crypto_available,
    generate_ed25519_keypair,
    load_detached_signatures,
    load_trust_store,
    sign_manifest_payload,
    verify_manifest_signatures,
    write_detached_signature,
)
from tests.helpers import GitRepo, invoke

CONTRACT_TOML = (
    'schema = 2\n[task]\nid = "sign-task"\ntitle = "Signing check"\n'
    '[[claims]]\nid = "C1"\nstatement = "README exists"\nkind = "file_exists"\npath = "README.md"\n'
)


@unittest.skipUnless(crypto_available(), "PyCA cryptography not installed")
class SigningLifecycleTests(unittest.TestCase):
    def test_keygen_outside_repo_and_refuse_inside_repo(self) -> None:
        with GitRepo() as repo, tempfile.TemporaryDirectory() as key_dir:
            key_root = Path(key_dir)
            with self.assertRaises(SigningError):
                generate_ed25519_keypair(
                    repo.root / "priv.pem",
                    key_root / "pub.pem",
                    repo_root=repo.root,
                )
            info = generate_ed25519_keypair(
                key_root / "priv.pem",
                key_root / "pub.pem",
                repo_root=repo.root,
            )
            self.assertEqual(info["algorithm"], "Ed25519")
            self.assertEqual(len(info["key_id"]), 16)
            self.assertEqual(info["key_id"], compute_key_id((key_root / "pub.pem").read_bytes()))

    def test_sign_trust_rotation_revocation_tamper_and_fail_closed(self) -> None:
        with GitRepo() as repo, tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            k1 = generate_ed25519_keypair(kd / "k1.priv.pem", kd / "k1.pub.pem", repo_root=repo.root)
            k2 = generate_ed25519_keypair(kd / "k2.priv.pem", kd / "k2.pub.pem", repo_root=repo.root)

            repo.write(".ctxproof-contract.toml", CONTRACT_TOML)
            repo.write("README.md", "# Test\n\nUpdated.\n")
            contract = parse_contract({"schema": 2, "task": {"id": "sign-task", "title": "Signing"}, "claims": [{"id": "C1", "statement": "exists", "kind": "file_exists", "path": "README.md"}]})
            report = repo.scan()
            manifest = build_manifest(
                repo.root,
                contract,
                report,
                verify_contract(repo.root, contract, report),
                evidence_path=".ctxproof/evidence.json",
                challenge_nonce="nonce-abc",
            )

            sig1 = sign_manifest_payload(manifest, kd / "k1.priv.pem", signer="release-ci", repo_root=repo.root)
            signed = dict(manifest)
            signed["signatures"] = [sig1]

            # Valid math, but signer not in trust store -> valid_untrusted (and fails --require-signature).
            untrusted = verify_manifest(repo.root, signed, manifest_path=".ctxproof/evidence.json")
            self.assertEqual(untrusted["authenticity"], "valid_untrusted")
            self.assertTrue(untrusted["signature_valid"])
            self.assertFalse(untrusted["signer_trusted"])

            req_untrusted = verify_manifest(
                repo.root,
                signed,
                manifest_path=".ctxproof/evidence.json",
                require_signature=True,
            )
            self.assertEqual(req_untrusted["status"], "unverifiable")

            # Build explicit trust store trusting k2 (rotated from k1) and revoking k1.
            ts_path = kd / "trust.json"
            ts_path.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "trusted_keys": [
                            {
                                "key_id": k2["key_id"],
                                "signer": "ci-signer-v2",
                                "public_key_pem": (kd / "k2.pub.pem").read_text(encoding="ascii"),
                                "predecessor_key_id": k1["key_id"],
                            }
                        ],
                        "revoked_keys": [{"key_id": k1["key_id"], "reason": "rotated out"}],
                    }
                ),
                encoding="utf-8",
            )
            ts = load_trust_store(ts_path)

            # k1 signature now rejected as revoked_signer.
            revoked_res = verify_manifest_signatures(signed, trust_store=ts)
            self.assertEqual(revoked_res["authenticity"], "revoked_signer")
            self.assertFalse(revoked_res["signer_trusted"])

            # Sign with k2 -> valid_trusted!
            sig2 = sign_manifest_payload(manifest, kd / "k2.priv.pem", signer="ci-signer-v2", repo_root=repo.root)
            signed2 = dict(manifest)
            signed2["signatures"] = [sig2]
            trusted_res = verify_manifest(
                repo.root,
                signed2,
                manifest_path=".ctxproof/evidence.json",
                trust_store=ts,
                require_signature=True,
                expected_nonce="nonce-abc",
            )
            self.assertEqual(trusted_res["status"], "valid")
            self.assertEqual(trusted_res["authenticity"], "valid_trusted")
            self.assertTrue(trusted_res["signature_valid"])
            self.assertTrue(trusted_res["signer_trusted"])

            # Flip one byte in signature -> invalid_signature.
            raw_sig = bytearray(base64.b64decode(sig2["signature"]))
            raw_sig[0] ^= 0xFF
            bad_sig = dict(sig2, signature=base64.b64encode(bytes(raw_sig)).decode("ascii"))
            tampered_sig_manifest = dict(manifest)
            tampered_sig_manifest["signatures"] = [bad_sig]
            inv_res = verify_manifest_signatures(tampered_sig_manifest, trust_store=ts)
            self.assertEqual(inv_res["authenticity"], "invalid_signature")
            self.assertFalse(inv_res["signature_valid"])

            # Expired key fails; boundary today == not_after remains valid.
            ts_exp = {
                "schema": 1,
                "trusted": {
                    k2["key_id"]: {
                        "key_id": k2["key_id"],
                        "signer": "ci-signer-v2",
                        "public_key_pem": (kd / "k2.pub.pem").read_text(encoding="ascii"),
                        "not_after": "2027-01-01",
                    }
                },
                "revoked": {},
            }
            exp_fail = verify_manifest_signatures(signed2, trust_store=ts_exp, today=_dt.date(2027, 1, 2))
            self.assertEqual(exp_fail["authenticity"], "invalid_signature")
            exp_boundary = verify_manifest_signatures(signed2, trust_store=ts_exp, today=_dt.date(2027, 1, 1))
            self.assertEqual(exp_boundary["authenticity"], "valid_trusted")

            # Simulated missing cryptography -> fails closed as unverifiable_no_crypto.
            with mock.patch("ctxproof.signing.crypto_available", return_value=False):
                no_crypto = verify_manifest_signatures(signed2, trust_store=ts)
                self.assertEqual(no_crypto["authenticity"], "unverifiable_no_crypto")
                self.assertIsNone(no_crypto["signature_valid"])

    def test_cli_keygen_sign_detached_and_verify(self) -> None:
        with GitRepo() as repo, tempfile.TemporaryDirectory() as key_dir:
            kd = Path(key_dir)
            priv = kd / "signer.priv"
            pub = kd / "signer.pub"
            code, out, err = invoke(["-C", str(repo.root), "evidence", "keygen", "--private", str(priv), "--public", str(pub), "--json"])
            self.assertEqual(code, 0, err)
            kp = json.loads(out)

            repo.write(".ctxproof-contract.toml", CONTRACT_TOML)
            repo.write("README.md", "# Updated\n")
            code, _, err = invoke(["-C", str(repo.root), "evidence", "create", "--nonce", "n-42"])
            self.assertEqual(code, 0, err)

            code, out, err = invoke(
                ["-C", str(repo.root), "evidence", "sign", "--key", str(priv), "--signer", "owner", "--detached"]
            )
            self.assertEqual(code, 0, err)
            self.assertIn(kp["key_id"], out)
            self.assertTrue((repo.root / ".ctxproof" / "evidence.json.sig.json").is_file())

            code, out, err = invoke(
                [
                    "-C",
                    str(repo.root),
                    "evidence",
                    "verify",
                    "--public-key",
                    str(pub),
                    "--require-signature",
                    "--expect-nonce",
                    "n-42",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, 0, out + err)
            status = json.loads(out)
            self.assertEqual(status["status"], "valid")
            self.assertEqual(status["authenticity"], "valid_trusted")
            self.assertEqual(status["signers"], ["owner"])

            # CLI evidence sign embedded + private key validation error paths
            code_emb, out_emb, err_emb = invoke(
                ["-C", str(repo.root), "evidence", "sign", "--key", str(priv), "--signer", "owner2"]
            )
            self.assertEqual(code_emb, 0, err_emb)
            self.assertIn("signed manifest", out_emb)
            loaded_after = load_manifest(repo.root, ".ctxproof/evidence.json")
            self.assertEqual(len(loaded_after["signatures"]), 1)

    def test_trust_store_validation_and_malformed_signature_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            kp = generate_ed25519_keypair(td / "p.priv", td / "p.pub")
            pub_pem = (td / "p.pub").read_text(encoding="ascii")

            with self.assertRaises(SigningError):
                load_trust_store(td / "missing.json")
            bad_json = td / "bad.json"
            bad_json.write_text("{", encoding="utf-8")
            with self.assertRaises(SigningError):
                load_trust_store(bad_json)
            bad_schema = td / "bad_schema.json"
            bad_schema.write_text(json.dumps({"schema": 2}), encoding="utf-8")
            with self.assertRaises(SigningError):
                load_trust_store(bad_schema)

            for entry in (
                "not-a-dict",
                {"public_key_pem": 123},
                {"public_key_pem": pub_pem, "key_id": "deadbeefdeadbeef"},
                {"public_key_pem": pub_pem, "not_after": "not-a-date"},
            ):
                ts = td / "ts.json"
                ts.write_text(json.dumps({"schema": 1, "trusted_keys": [entry], "revoked_keys": []}), encoding="utf-8")
                with self.assertRaises(SigningError):
                    load_trust_store(ts)

            bad_rev = td / "rev.json"
            bad_rev.write_text(json.dumps({"schema": 1, "trusted_keys": [], "revoked_keys": [123]}), encoding="utf-8")
            with self.assertRaises(SigningError):
                load_trust_store(bad_rev)

            # Valid trust store with string revoked entry + fallback public_key_pem without crypto
            ts_ok = td / "ok.json"
            ts_ok.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "trusted_keys": [{"public_key_pem": pub_pem, "signer": "ci"}],
                        "revoked_keys": ["0123456789abcdef"],
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_trust_store(ts_ok)
            self.assertIn(kp["key_id"], loaded["trusted"])
            self.assertIn("0123456789abcdef", loaded["revoked"])

            # Malformed embedded/detached signature structures
            self.assertEqual(verify_manifest_signatures({"signatures": "bad"})["authenticity"], "invalid_signature")
            self.assertEqual(verify_manifest_signatures({"signatures": [{"format": "wrong"}]})["authenticity"], "invalid_signature")
            self.assertEqual(
                verify_manifest_signatures({"signatures": [{"format": "ctxproof-sig-v1", "algorithm": "Ed25519", "key_id": "bad", "signature": "a"}]})["authenticity"],
                "invalid_signature",
            )
            self.assertEqual(
                verify_manifest_signatures({"signatures": [{"format": "ctxproof-sig-v1", "algorithm": "Ed25519", "key_id": "0123456789abcdef", "signature": "AA=="}]})["authenticity"],
                "invalid_signature",
            )

            # Detached signatures file error & write/load list path
            manifest_file = td / "evidence.json"
            manifest_file.write_text("{}", encoding="utf-8")
            sig_path = write_detached_signature(manifest_file, {"format": "ctxproof-sig-v1", "key_id": kp["key_id"]})
            self.assertEqual(len(load_detached_signatures(manifest_file)), 1)
            sig_path.write_text('{"bad": 1}', encoding="utf-8")
            with self.assertRaises(SigningError):
                load_detached_signatures(manifest_file)
            sig_path.write_text("[{\"format\": \"ctxproof-sig-v1\"}]", encoding="utf-8")
            self.assertEqual(len(load_detached_signatures(manifest_file)), 1)


if __name__ == "__main__":
    unittest.main()
