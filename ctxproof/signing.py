"""Optional Ed25519 signing, trust-store management, rotation, and revocation.

Cryptographic primitives are provided exclusively by PyCA ``cryptography``
when the optional ``signing`` extra is installed. This module never implements
custom cryptographic primitives and fails closed (returning ``unverifiable``)
when signature verification is requested without the crypto backend.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import re
from pathlib import Path

from .budgets import parse_json_bounded
from .textsafe import clean_inline

SIGNATURE_FORMAT = "ctxproof-sig-v1"
SIGNATURE_ALGORITHM = "Ed25519"
DOMAIN_SEPARATOR = b"ctxproof-evidence-signature-v1\0"
POLICY_SIGNATURE_DOMAIN = b"ctxproof-policy-signature-v1\0"
TRUST_STORE_SCHEMA = 1
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class SigningError(Exception):
    """Raised when key loading, signing, trust policy, or signature parsing fails."""


def crypto_available() -> bool:
    """Return True if PyCA ``cryptography`` Ed25519 support is importable."""

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: F401
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        return True
    except ImportError:
        return False


def _import_ed25519():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise SigningError(
            "cryptographic signing/verification requires the optional 'cryptography' "
            "package (install with: pip install 'ctxproof[signing]')"
        ) from exc
    return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature


def canonical_json_bytes(payload: dict) -> bytes:
    """Serialize ``payload`` deterministically using strict UTF-8 canonical JSON (rejects NaN/Inf)."""

    try:
        rendered = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (ValueError, TypeError) as exc:
        raise SigningError(f"payload cannot be canonically serialized: {exc}") from exc
    return rendered.encode("utf-8")


def _spki_der(public_key_pem: bytes) -> bytes:
    _, Ed25519PublicKey, serialization, _ = _import_ed25519()
    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise SigningError("only Ed25519 public keys are supported")
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def compute_key_fingerprint(public_key_pem: bytes) -> str:
    """Return full ``sha256:<64-hex>`` SPKI fingerprint for an Ed25519 public key."""

    return "sha256:" + hashlib.sha256(_spki_der(public_key_pem)).hexdigest()


def compute_key_id(public_key_pem: bytes) -> str:
    """Compute a deterministic 16-hex key identifier from SPKI DER public key bytes."""

    return hashlib.sha256(_spki_der(public_key_pem)).hexdigest()[:16]


def ensure_private_key_outside_repo(key_path: Path, repo_root: Path | None) -> None:
    """Refuse private keys located inside an inspected git repository working tree."""

    if repo_root is None:
        return
    try:
        real_key = os.path.realpath(key_path)
        real_repo = os.path.realpath(repo_root)
        if os.path.commonpath([real_repo, real_key]) == real_repo:
            raise SigningError(
                "refusing to create or use a private key inside the repository working tree; "
                "store private keys outside source control"
            )
    except ValueError:
        return


def generate_ed25519_keypair(
    private_path: Path,
    public_path: Path,
    *,
    repo_root: Path | None = None,
) -> dict[str, str]:
    """Generate an Ed25519 PEM keypair outside repository bounds."""

    Ed25519PrivateKey, _, serialization, _ = _import_ed25519()
    ensure_private_key_outside_repo(private_path, repo_root)
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(private_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_pem)
    except Exception:
        raise
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass
    public_path.write_bytes(public_pem)
    key_id = compute_key_id(public_pem)
    return {
        "key_id": key_id,
        "key_fingerprint": compute_key_fingerprint(public_pem),
        "algorithm": SIGNATURE_ALGORITHM,
        "private_key": str(private_path),
        "public_key": str(public_path),
    }


def sign_manifest_payload(
    manifest: dict[str, object],
    private_key_path: Path,
    *,
    signer: str,
    repo_root: Path | None = None,
) -> dict[str, str]:
    """Create a domain-separated Ed25519 signature over ``manifest`` (without ``signatures``)."""

    Ed25519PrivateKey, _, serialization, _ = _import_ed25519()
    ensure_private_key_outside_repo(private_key_path, repo_root)
    if not private_key_path.is_file():
        raise SigningError(f"private key file not found: {private_key_path}")
    try:
        priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    except Exception as exc:
        raise SigningError(f"cannot load private key {private_key_path}: {exc}") from exc
    if not isinstance(priv, Ed25519PrivateKey):
        raise SigningError("private key is not an Ed25519 PKCS8 key")

    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = compute_key_id(pub_pem)
    pub_sha = hashlib.sha256(pub_pem).hexdigest()

    body = {k: v for k, v in manifest.items() if k != "signatures"}
    message = DOMAIN_SEPARATOR + canonical_json_bytes(body)
    sig_bytes = priv.sign(message)

    return {
        "format": SIGNATURE_FORMAT,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "signer": clean_inline(signer) or f"key:{key_id}",
        "public_key_sha256": pub_sha,
        "public_key_pem": pub_pem.decode("ascii"),
        "signature": base64.b64encode(sig_bytes).decode("ascii"),
    }


def load_trust_store(path: Path) -> dict[str, object]:
    """Load and validate an explicit JSON trust store with trusted and revoked keys."""

    if not path.is_file():
        raise SigningError(f"trust store file not found: {path}")
    try:
        data = parse_json_bounded(path.read_text(encoding="utf-8"), label="trust store")
    except Exception as exc:
        raise SigningError(f"cannot read trust store {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != TRUST_STORE_SCHEMA:
        raise SigningError(f"trust store must declare schema = {TRUST_STORE_SCHEMA}")

    trusted = data.get("trusted_keys", [])
    revoked = data.get("revoked_keys", [])
    if not isinstance(trusted, list) or not isinstance(revoked, list):
        raise SigningError("trust store 'trusted_keys' and 'revoked_keys' must be lists")

    trusted_by_id: dict[str, dict[str, object]] = {}
    for idx, entry in enumerate(trusted, start=1):
        if not isinstance(entry, dict):
            raise SigningError(f"trusted_keys[{idx}] must be an object")
        pem = entry.get("public_key_pem")
        signer = entry.get("signer")
        if not isinstance(pem, str) or not pem.strip() or not isinstance(signer, str) or not signer.strip():
            raise SigningError(f"trusted_keys[{idx}] requires 'signer' and 'public_key_pem'")
        not_after = entry.get("not_after")
        if not_after is not None:
            if not isinstance(not_after, str):
                raise SigningError(f"trusted_keys[{idx}].not_after must be ISO YYYY-MM-DD")
            try:
                _dt.date.fromisoformat(not_after)
            except ValueError as exc:
                raise SigningError(f"trusted_keys[{idx}].not_after invalid ISO date") from exc
        if crypto_available():
            computed_id = compute_key_id(pem.encode("ascii"))
            given_id = entry.get("key_id")
            if given_id is not None and given_id != computed_id:
                raise SigningError(
                    f"trusted_keys[{idx}] key_id mismatch (declared {given_id}, actual {computed_id})"
                )
            kid = computed_id
        else:
            given_id = entry.get("key_id")
            if not isinstance(given_id, str) or not _KEY_ID_RE.match(given_id):
                raise SigningError(
                    f"trusted_keys[{idx}].key_id must be 16 hex chars when verifying without crypto"
                )
            kid = given_id
        trusted_by_id[kid] = {
            "key_id": kid,
            "signer": clean_inline(signer),
            "public_key_pem": pem,
            "not_after": not_after,
            "predecessor_key_id": entry.get("predecessor_key_id"),
        }

    revoked_by_id: dict[str, dict[str, object]] = {}
    for idx, entry in enumerate(revoked, start=1):
        if isinstance(entry, str) and _KEY_ID_RE.match(entry):
            revoked_by_id[entry] = {"key_id": entry, "reason": "revoked"}
        elif isinstance(entry, dict) and isinstance(entry.get("key_id"), str):
            kid = str(entry["key_id"])
            revoked_by_id[kid] = {
                "key_id": kid,
                "reason": clean_inline(entry.get("reason") or "revoked"),
            }
        else:
            raise SigningError(f"revoked_keys[{idx}] must be key_id string or object")

    return {"schema": TRUST_STORE_SCHEMA, "trusted": trusted_by_id, "revoked": revoked_by_id}


def verify_manifest_signatures(
    manifest: dict[str, object],
    *,
    detached_signatures: list[dict[str, object]] | None = None,
    trust_store: dict[str, object] | None = None,
    public_key_pem: bytes | None = None,
    today: _dt.date | None = None,
) -> dict[str, object]:
    """Verify embedded and/or detached Ed25519 signatures on a manifest."""

    embedded = manifest.get("signatures")
    signatures: list[dict[str, object]] = []
    if isinstance(embedded, list):
        signatures.extend(item for item in embedded if isinstance(item, dict))
    elif embedded is not None:
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": ["manifest signatures field is malformed"],
        }
    if detached_signatures:
        signatures.extend(detached_signatures)

    if not signatures:
        return {
            "authenticity": "unsigned",
            "signature_valid": None,
            "signer_trusted": None,
            "signers": [],
            "reasons": [],
        }

    if not crypto_available():
        return {
            "authenticity": "unverifiable_no_crypto",
            "signature_valid": None,
            "signer_trusted": None,
            "signers": [
                clean_inline(sig.get("signer") or sig.get("key_id") or "unknown")
                for sig in signatures
            ],
            "reasons": [
                "signature verification requires optional 'cryptography' package; failing closed"
            ],
        }

    _, Ed25519PublicKey, serialization, InvalidSignature = _import_ed25519()
    body = {k: v for k, v in manifest.items() if k != "signatures"}
    message = DOMAIN_SEPARATOR + canonical_json_bytes(body)
    current_date = today or _dt.date.today()

    trusted_map: dict[str, dict[str, object]] = (
        dict(trust_store["trusted"]) if trust_store else {}  # type: ignore[arg-type]
    )
    revoked_map: dict[str, dict[str, object]] = (
        dict(trust_store["revoked"]) if trust_store else {}  # type: ignore[arg-type]
    )

    reasons: list[str] = []
    any_invalid = False
    any_revoked = False
    any_valid_trusted = False
    any_valid_untrusted = False
    signers: list[str] = []

    for index, sig in enumerate(signatures, start=1):
        if sig.get("format") != SIGNATURE_FORMAT or sig.get("algorithm") != SIGNATURE_ALGORITHM:
            any_invalid = True
            reasons.append(f"signature[{index}] has unsupported format or algorithm")
            continue
        key_id = sig.get("key_id")
        sig_b64 = sig.get("signature")
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id) or not isinstance(sig_b64, str):
            any_invalid = True
            reasons.append(f"signature[{index}] missing key_id or signature bytes")
            continue

        if key_id in revoked_map:
            any_revoked = True
            reasons.append(
                f"signing key {key_id} is revoked ({revoked_map[key_id]['reason']})"
            )

        # Resolve verification public key strictly from trust store or explicit operator PEM first,
        # falling back to embedded public_key_pem ONLY to mark valid_untrusted cleanly.
        key_source_pem: bytes | None = None
        is_explicit_trusted = False
        if key_id in trusted_map:
            entry = trusted_map[key_id]
            key_source_pem = str(entry["public_key_pem"]).encode("ascii")
            not_after = entry.get("not_after")
            if isinstance(not_after, str) and current_date > _dt.date.fromisoformat(not_after):
                any_invalid = True
                reasons.append(f"trusted signing key {key_id} expired on {not_after}")
                continue
            is_explicit_trusted = True
        elif public_key_pem is not None:
            if compute_key_id(public_key_pem) == key_id:
                key_source_pem = public_key_pem
                is_explicit_trusted = True
        elif isinstance(sig.get("public_key_pem"), str):
            key_source_pem = str(sig["public_key_pem"]).encode("ascii")
            is_explicit_trusted = False

        if key_source_pem is None:
            any_invalid = True
            reasons.append(f"signature[{index}] key {key_id} public key unavailable")
            continue

        try:
            pub = serialization.load_pem_public_key(key_source_pem)
            if not isinstance(pub, Ed25519PublicKey):
                raise SigningError("key is not Ed25519")
            computed_id = compute_key_id(key_source_pem)
            if computed_id != key_id:
                raise SigningError("key_id mismatch")
            raw_sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            pub.verify(raw_sig, message)
        except (InvalidSignature, SigningError, ValueError, TypeError) as exc:
            any_invalid = True
            reasons.append(f"signature[{index}] verification failed ({clean_inline(exc)})")
            continue

        signer_label = clean_inline(
            (trusted_map[key_id]["signer"] if key_id in trusted_map else sig.get("signer"))
            or f"key:{key_id}"
        )
        signers.append(signer_label)
        if key_id in revoked_map:
            continue
        if is_explicit_trusted:
            any_valid_trusted = True
        else:
            any_valid_untrusted = True
            reasons.append(f"signature from key {key_id} is mathematically valid but signer is not in trust store")

    if any_revoked:
        authenticity = "revoked_signer"
        sig_valid: bool | None = not any_invalid
        trusted_flag: bool | None = False
    elif any_invalid:
        authenticity = "invalid_signature"
        sig_valid = False
        trusted_flag = False
    elif any_valid_trusted:
        authenticity = "valid_trusted"
        sig_valid = True
        trusted_flag = True
    elif any_valid_untrusted:
        authenticity = "valid_untrusted"
        sig_valid = True
        trusted_flag = False
    else:
        authenticity = "invalid_signature"
        sig_valid = False
        trusted_flag = False

    return {
        "authenticity": authenticity,
        "signature_valid": sig_valid,
        "signer_trusted": trusted_flag,
        "signers": signers,
        "reasons": reasons,
    }


def write_detached_signature(manifest_path: Path, signature: dict[str, str]) -> Path:
    """Write or append a detached signature envelope beside ``manifest_path`` (``<file>.sig.json``)."""

    sig_path = manifest_path.with_name(manifest_path.name + ".sig.json")
    existing: list[dict[str, object]] = []
    if sig_path.is_file():
        try:
            loaded = parse_json_bounded(sig_path.read_text(encoding="utf-8"), label="detached signature")
            if isinstance(loaded, dict) and isinstance(loaded.get("signatures"), list):
                existing = [s for s in loaded["signatures"] if isinstance(s, dict)]
        except Exception:
            existing = []
    existing.append(dict(signature))
    envelope = {
        "schema": 1,
        "format": SIGNATURE_FORMAT,
        "signatures": existing,
    }
    sig_path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return sig_path


def load_detached_signatures(manifest_path: Path) -> list[dict[str, object]]:
    """Read detached signature entries from ``<manifest_path>.sig.json`` if present."""

    sig_path = manifest_path.with_name(manifest_path.name + ".sig.json")
    if not sig_path.is_file():
        return []
    try:
        loaded = parse_json_bounded(sig_path.read_text(encoding="utf-8"), label="detached signature")
    except Exception as exc:
        raise SigningError(f"cannot read detached signature {sig_path}: {exc}") from exc
    if isinstance(loaded, dict) and isinstance(loaded.get("signatures"), list):
        return [s for s in loaded["signatures"] if isinstance(s, dict)]
    if isinstance(loaded, list):
        return [s for s in loaded if isinstance(s, dict)]
    raise SigningError(f"malformed detached signature file: {sig_path}")


def sign_policy_payload(
    policy_bytes: bytes,
    private_key_path: Path,
    *,
    signer: str,
    repo_root: Path | None = None,
) -> dict[str, object]:
    """Sign raw TOML policy bytes using ``POLICY_SIGNATURE_DOMAIN`` separation."""

    Ed25519PrivateKey, _, serialization, _ = _import_ed25519()
    ensure_private_key_outside_repo(private_key_path, repo_root)
    if not private_key_path.is_file():
        raise SigningError(f"private key file not found: {private_key_path}")
    try:
        priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    except Exception as exc:
        raise SigningError(f"cannot load private key {private_key_path}: {exc}") from exc
    if not isinstance(priv, Ed25519PrivateKey):
        raise SigningError("private key is not an Ed25519 PKCS8 key")

    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = compute_key_id(pub_pem)
    digest_bytes = hashlib.sha256(policy_bytes).digest()
    sig_bytes = priv.sign(POLICY_SIGNATURE_DOMAIN + digest_bytes)
    return {
        "schema": 1,
        "format": SIGNATURE_FORMAT,
        "algorithm": SIGNATURE_ALGORITHM,
        "policy_sha256": hashlib.sha256(policy_bytes).hexdigest(),
        "key_id": key_id,
        "key_fingerprint": compute_key_fingerprint(pub_pem),
        "signer": clean_inline(signer) or f"key:{key_id}",
        "public_key_pem": pub_pem.decode("ascii"),
        "signature": base64.b64encode(sig_bytes).decode("ascii"),
    }


def write_detached_policy_signature(policy_path: Path, signature_envelope: dict[str, object]) -> Path:
    """Write detached policy signature envelope beside ``policy_path`` (``<file>.sig.json``)."""

    sig_path = policy_path.with_name(policy_path.name + ".sig.json")
    sig_path.write_text(
        json.dumps(signature_envelope, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return sig_path


def load_detached_policy_signature(policy_path: Path) -> dict[str, object] | None:
    """Read detached policy signature envelope if present."""

    sig_path = policy_path.with_name(policy_path.name + ".sig.json")
    if not sig_path.is_file():
        return None
    try:
        loaded = parse_json_bounded(sig_path.read_text(encoding="utf-8"), label="policy signature")
    except Exception as exc:
        raise SigningError(f"cannot read detached policy signature {sig_path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise SigningError(f"malformed policy signature envelope: {sig_path}")
    return loaded


def verify_policy_signature(
    policy_bytes: bytes,
    sig_envelope: dict[str, object] | None,
    *,
    trust_store: dict[str, object] | None = None,
    public_key_pem: bytes | None = None,
    today: _dt.date | None = None,
) -> dict[str, object]:
    """Verify Ed25519 signature over raw policy bytes against trust store or operator PEM."""

    if sig_envelope is None:
        return {
            "authenticity": "unsigned",
            "signature_valid": None,
            "signer_trusted": None,
            "signers": [],
            "reasons": ["policy is unsigned"],
        }
    if not crypto_available():
        return {
            "authenticity": "unverifiable_no_crypto",
            "signature_valid": None,
            "signer_trusted": None,
            "signers": [],
            "reasons": ["cannot verify policy signature without optional 'cryptography' extra"],
        }

    _, Ed25519PublicKey, serialization, InvalidSignature = _import_ed25519()
    current_date = today or _dt.date.today()
    if (
        sig_envelope.get("format") != SIGNATURE_FORMAT
        or sig_envelope.get("algorithm") != SIGNATURE_ALGORITHM
    ):
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": ["unsupported policy signature format or algorithm"],
        }
    actual_sha = hashlib.sha256(policy_bytes).hexdigest()
    if sig_envelope.get("policy_sha256") != actual_sha:
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": ["policy digest does not match signed policy_sha256"],
        }

    key_id = sig_envelope.get("key_id")
    sig_b64 = sig_envelope.get("signature")
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id) or not isinstance(sig_b64, str):
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": ["policy signature missing valid key_id or signature bytes"],
        }

    trusted_map: dict[str, dict[str, object]] = dict(trust_store["trusted"]) if trust_store else {}  # type: ignore[arg-type]
    revoked_map: dict[str, dict[str, object]] = dict(trust_store["revoked"]) if trust_store else {}  # type: ignore[arg-type]
    if key_id in revoked_map:
        return {
            "authenticity": "revoked_signer",
            "signature_valid": None,
            "signer_trusted": False,
            "signers": [],
            "reasons": [f"policy signing key {key_id} is revoked ({revoked_map[key_id]['reason']})"],
        }

    key_source_pem: bytes | None = None
    is_trusted = False
    if key_id in trusted_map:
        entry = trusted_map[key_id]
        not_after = entry.get("not_after")
        if isinstance(not_after, str) and current_date > _dt.date.fromisoformat(not_after):
            return {
                "authenticity": "invalid_signature",
                "signature_valid": False,
                "signer_trusted": False,
                "signers": [],
                "reasons": [f"trusted policy signing key {key_id} expired on {not_after}"],
            }
        key_source_pem = str(entry["public_key_pem"]).encode("ascii")
        is_trusted = True
    elif public_key_pem is not None and compute_key_id(public_key_pem) == key_id:
        key_source_pem = public_key_pem
        is_trusted = True
    elif isinstance(sig_envelope.get("public_key_pem"), str):
        key_source_pem = str(sig_envelope["public_key_pem"]).encode("ascii")

    if key_source_pem is None:
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": [f"policy signing key {key_id} public key unavailable"],
        }

    try:
        pub = serialization.load_pem_public_key(key_source_pem)
        if not isinstance(pub, Ed25519PublicKey) or compute_key_id(key_source_pem) != key_id:
            raise SigningError("policy key mismatch")
        pub.verify(
            base64.b64decode(sig_b64.encode("ascii"), validate=True),
            POLICY_SIGNATURE_DOMAIN + hashlib.sha256(policy_bytes).digest(),
        )
    except (InvalidSignature, SigningError, ValueError, TypeError) as exc:
        return {
            "authenticity": "invalid_signature",
            "signature_valid": False,
            "signer_trusted": False,
            "signers": [],
            "reasons": [f"policy signature verification failed ({clean_inline(exc)})"],
        }

    signer_label = clean_inline(
        (trusted_map[key_id]["signer"] if key_id in trusted_map else sig_envelope.get("signer"))
        or f"key:{key_id}"
    )
    return {
        "authenticity": "valid_trusted" if is_trusted else "valid_untrusted",
        "signature_valid": True,
        "signer_trusted": is_trusted,
        "signers": [signer_label],
        "reasons": [] if is_trusted else [f"policy signed by valid key {key_id} not in trust store"],
    }
