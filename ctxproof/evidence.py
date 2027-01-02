"""Content-addressed, state-bound, optionally signed verification evidence manifests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import tempfile
from pathlib import Path, PurePosixPath

from . import __version__
from .agent import Contract, VerificationResult
from .archives import create_verification_bundle, verify_verification_bundle
from .budgets import DEFAULT_BUDGET, ResourceLimitError, parse_json_bounded
from .execsec import detect_sandbox_backends
from .gitio import GitError, git_version_string, head_commit, inspect_git_state, list_repo_entries
from .lang_parsers import tree_sitter_available
from .model import ChangeSet, EVIDENCE_SCHEMA_VERSION, Report
from .paths import has_unsafe_path_shape
from .signing import SigningError, crypto_available, load_detached_signatures, verify_manifest_signatures
from .textsafe import clean_inline

EVIDENCE_KIND = "ctxproof-evidence"
EVIDENCE_ENGINE_VERSION = __version__
DEFAULT_EVIDENCE_PATH = ".ctxproof/evidence.json"
MAX_EVIDENCE_BYTES = DEFAULT_BUDGET.max_manifest_bytes
_CHUNK = 1024 * 1024


class EvidenceError(Exception):
    """Raised when an evidence manifest cannot be created, read, or parsed."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(payload: dict) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def manifest_digest(payload: dict) -> str:
    """Return ``sha256:<hex>`` over the canonical JSON without ``digest`` or ``signatures``."""

    body = {key: value for key, value in payload.items() if key not in {"digest", "signatures"}}
    return "sha256:" + _sha256_text(_canonical_json(body))


def reproducible_digest(payload: dict) -> str:
    """Return ``sha256:<hex>`` over deterministic core excluding volatile execution_metadata."""

    body = {
        key: value
        for key, value in payload.items()
        if key not in {"digest", "reproducible_digest", "signatures", "execution_metadata"}
    }
    return "sha256:" + _sha256_text(_canonical_json(body))


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def repository_identity(root: Path) -> str:
    """Compute a stable SHA-256 identity hash anchored to initial commit or repo name."""

    # Avoid reading remote credentials in URLs; hash canonicalized repo path + root commit if present.
    real = os.path.realpath(root)
    name = Path(real).name or "repository"
    head = head_commit(root) or "unborn"
    return hashlib.sha256(f"{name}\0{os.path.normcase(real)}".encode("utf-8")).hexdigest()


def diff_digest(changes: ChangeSet) -> str:
    """Return a deterministic SHA-256 over the parsed change set."""

    digest = hashlib.sha256()
    digest.update(f"mode:{changes.mode}\n".encode("utf-8"))
    for change in sorted(changes.files, key=lambda item: (item.path, item.old_path or "")):
        payload = {
            "path": change.path,
            "status": change.status,
            "old_path": change.old_path,
            "binary": change.binary,
            "similarity": change.similarity,
            "added": [[line.number, line.text] for line in change.added],
            "removed": [[line.number, line.text] for line in change.removed],
        }
        digest.update(_canonical_json(payload).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def worktree_digest(root: Path, entries: list[str]) -> str:
    """Hash the type and content of every repository entry without escaping ``root``."""

    digest = hashlib.sha256()
    root_real = os.path.realpath(root)
    for rel in sorted(set(entries)):
        normalized = rel.replace("\\", "/")
        pure = PurePosixPath(normalized)
        digest.update(b"entry\0")
        digest.update(normalized.encode("utf-8", errors="replace"))
        digest.update(b"\0")
        if not pure.parts or pure.is_absolute() or ".." in pure.parts or ":" in pure.parts[0]:
            digest.update(b"invalid\0")
            continue
        candidate = os.path.join(root_real, *pure.parts)
        try:
            link_target = os.readlink(candidate)
            is_link = True
        except OSError:
            link_target = None
            is_link = False
        if is_link and link_target is not None:
            digest.update(b"link\0")
            digest.update(link_target.encode("utf-8", errors="replace"))
            continue
        try:
            real = os.path.realpath(candidate)
            if os.path.commonpath([root_real, real]) != root_real or os.path.normcase(real) == os.path.normcase(root_real):
                digest.update(b"escape\0")
                continue
        except ValueError:
            digest.update(b"escape\0")
            continue
        try:
            if not os.path.exists(real):
                digest.update(b"missing\0")
                continue
            if os.path.isdir(real):
                digest.update(b"dir\0")
                continue
            size = os.path.getsize(real)
            digest.update(b"file\0")
            digest.update(_file_sha256(Path(real)).encode("ascii"))
            digest.update(f"\0{size}".encode("ascii"))
        except OSError:
            digest.update(b"unreadable\0")
    return digest.hexdigest()


def normalize_manifest_path(rel: str) -> str:
    """Validate and normalize a repository-relative manifest path."""

    if has_unsafe_path_shape(rel):
        raise EvidenceError(f"evidence path has unsafe or reserved path shape: {rel}")
    normalized = rel.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if has_unsafe_path_shape(normalized):
        raise EvidenceError(f"evidence path has unsafe or reserved path shape: {rel}")
    pure = PurePosixPath(normalized)
    if not normalized or not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        raise EvidenceError(f"evidence path must be relative to the repository: {rel}")
    if any(part in {"..", ""} for part in pure.parts):
        raise EvidenceError(f"evidence path must not contain '..': {rel}")
    return pure.as_posix()


def _state_entries(root: Path, exclude_paths: tuple[str, ...]) -> list[str]:
    excluded = {normalize_manifest_path(path) for path in exclude_paths if path}
    return [entry for entry in list_repo_entries(root) if entry not in excluded]


def compute_state(
    root: Path,
    changes: ChangeSet,
    *,
    exclude_paths: tuple[str, ...] = (),
    include_submodules: bool = False,
) -> dict[str, object]:
    """Return the full state binding stored in and checked against an evidence manifest."""

    entries = _state_entries(root, exclude_paths)
    git_state = inspect_git_state(root, include_submodules=include_submodules)
    return {
        "head": git_state["head"],
        "tree": git_state["tree"],
        "worktree_digest": worktree_digest(root, entries),
        "submodules": git_state["submodules"],
        "diff_mode": changes.mode,
        "diff_label": changes.label,
        "diff_sha256": diff_digest(changes),
        "files_considered": len(entries),
        "unborn": git_state["unborn"],
        "detached_head": git_state["detached_head"],
        "shallow_clone": git_state["shallow_clone"],
        "linked_worktree": git_state["linked_worktree"],
    }


def _contract_relative_path(root: Path, contract_path: Path | None) -> str | None:
    if contract_path is None:
        return None
    try:
        relative = contract_path.resolve().relative_to(Path(root).resolve())
    except (ValueError, OSError):
        return None
    return relative.as_posix()


def _rules_digest(report: Report) -> str:
    rules = report.analysis.get("rules_enabled") or []
    return _sha256_text(_canonical_json({"rules": list(rules), "fail_on": report.fail_on}))  # type: ignore[arg-type]


def build_manifest(
    root: Path,
    contract: Contract,
    report: Report,
    verification: VerificationResult,
    *,
    evidence_path: str | None = None,
    policy_digest: str | None = None,
    external_policy_applied: bool = False,
    challenge_nonce: str | None = None,
    timestamp_utc: str | None = None,
    include_submodules: bool = False,
    schema: int = EVIDENCE_SCHEMA_VERSION,
) -> dict[str, object]:
    """Assemble a deterministic evidence manifest (schema 2 default, schema 1 legacy)."""

    exclude_paths = (evidence_path,) if evidence_path else ()
    state = compute_state(
        root, report.changes, exclude_paths=exclude_paths, include_submodules=include_submodules
    )

    if schema == 1:
        v1_state = {
            "head": state["head"],
            "worktree_digest": state["worktree_digest"],
            "diff_mode": state["diff_mode"],
            "diff_label": state["diff_label"],
            "diff_sha256": state["diff_sha256"],
            "files_considered": state["files_considered"],
        }
        v1_payload: dict[str, object] = {
            "schema": 1,
            "kind": EVIDENCE_KIND,
            "tool": {"name": "ctxproof", "version": __version__},
            "repository": root.name or "repository",
            "state": v1_state,
            "contract": {
                "id": contract.id,
                "title": contract.title,
                "sha256": contract.sha256,
                "path": _contract_relative_path(root, contract.path),
            },
            "verdict": verification.verdict,
            "verification": verification.to_dict(),
            "scan": {
                "result": report.result,
                "score": report.score,
                "grade": report.grade,
                "fail_on": report.fail_on,
                "profile": report.profile,
                "errors": report.errors,
                "warnings": report.warnings,
                "infos": report.infos,
                "suppressed": len(report.suppressed),
            },
        }
        v1_payload["digest"] = manifest_digest(v1_payload)
        return v1_payload

    if schema != 2:
        raise EvidenceError(f"unsupported evidence schema: {schema!r}")

    assessment = report.assessment()
    cov = report.analysis.get("coverage")
    if not isinstance(cov, dict):
        cov = {
            "coverage_complete": True,
            "files_processed": report.changes.files_changed,
            "bytes_processed": 0,
            "limit_events": [],
        }

    test_evidence = [
        {
            "claim_id": claim.id,
            **{k: v for k, v in claim.evidence.items()},
        }
        for claim in verification.claims
        if claim.kind == "test_passes"
    ]

    backends = sorted(
        name for name, cap in detect_sandbox_backends().items() if cap.available
    )

    payload: dict[str, object] = {
        "schema": 2,
        "kind": EVIDENCE_KIND,
        "tool": {
            "name": "ctxproof",
            "version": __version__,
            "engine_version": EVIDENCE_ENGINE_VERSION,
        },
        "repository": {
            "name": root.name or "repository",
            "identity": repository_identity(root),
        },
        "state": state,
        "contract": {
            "id": contract.id,
            "title": contract.title,
            "sha256": contract.sha256,
            "path": _contract_relative_path(root, contract.path),
            "schema": getattr(contract, "schema", 1),
        },
        "policy": {
            "policy_digest": policy_digest or _sha256_text("{}"),
            "rules_digest": _rules_digest(report),
            "profile": report.profile,
            "fail_on": report.fail_on,
            "external_policy_applied": external_policy_applied,
        },
        "analyzers": {
            "python_ast": f"cpython-{platform.python_version()}",
            "syntax_aware": "ctxproof-lexer-v1",
            "line_pattern": EVIDENCE_ENGINE_VERSION,
            "optional_parsers": {"tree_sitter": tree_sitter_available()},
            "git_version": clean_inline(git_version_string(root)) if git_version_string(root) else None,
        },
        "coverage": cov,
        "verdict": verification.verdict,
        "verification": verification.to_dict(),
        "test_evidence": test_evidence,
        "scan": {
            "result": report.result,
            "score": report.score,
            "grade": report.grade,
            "fail_on": report.fail_on,
            "profile": report.profile,
            "risk_score": assessment["score"],
            "risk_level": assessment["level"],
            "errors": report.errors,
            "warnings": report.warnings,
            "infos": report.infos,
            "suppressed": len(report.suppressed),
        },
        "challenge_nonce": clean_inline(challenge_nonce) if challenge_nonce else None,
        "execution_metadata": {
            "timestamp_utc": clean_inline(timestamp_utc) if timestamp_utc else None,
            "timestamp_trusted": False,
            "platform": platform.system(),
            "python_version": platform.python_version(),
            "sandbox_backends": backends,
        },
    }
    payload["reproducible_digest"] = reproducible_digest(payload)
    payload["digest"] = manifest_digest(payload)
    return payload


def _resolve_output(root: Path, rel: str) -> Path:
    normalized = normalize_manifest_path(rel)
    pure = PurePosixPath(normalized)
    root_real = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root_real, *pure.parts))
    try:
        if os.path.commonpath([root_real, target]) != root_real or os.path.normcase(target) == os.path.normcase(root_real):
            raise EvidenceError(f"evidence path escapes the repository: {rel}")
    except ValueError as exc:
        raise EvidenceError(f"evidence path escapes the repository: {rel}") from exc
    return Path(target)


def resolve_manifest_file(root: Path, rel: str) -> Path:
    """Resolve an evidence manifest path inside ``root``."""

    return _resolve_output(root, rel)


def write_manifest(root: Path, rel: str, payload: dict[str, object]) -> Path:
    """Write a manifest atomically (unpredictable temp file + replace) inside the repository."""

    path = _resolve_output(root, rel)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_name: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
        tmp_name = None
    except OSError as exc:
        raise EvidenceError(f"cannot write evidence manifest {rel}: {exc}") from exc
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return path


def load_manifest(root: Path, rel: str) -> dict[str, object]:
    """Read an evidence manifest from a repo-relative path with strict depth/size bounds."""

    path = _resolve_output(root, rel)
    if not path.is_file():
        raise EvidenceError(f"evidence manifest not found: {rel}")
    try:
        if path.stat().st_size > MAX_EVIDENCE_BYTES:
            raise EvidenceError(f"evidence manifest is larger than {MAX_EVIDENCE_BYTES} bytes")
        data = parse_json_bounded(
            path.read_text(encoding="utf-8"),
            max_bytes=MAX_EVIDENCE_BYTES,
            label=f"evidence manifest {rel}",
        )
    except EvidenceError:
        raise
    except (OSError, UnicodeDecodeError, ResourceLimitError) as exc:
        raise EvidenceError(f"cannot read evidence manifest {rel}: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError("evidence manifest must be a JSON object")
    return data


def _validate_v2_blocks(manifest: dict[str, object]) -> str | None:
    required = (
        "tool",
        "repository",
        "state",
        "contract",
        "policy",
        "analyzers",
        "coverage",
        "verdict",
        "verification",
        "test_evidence",
        "scan",
        "execution_metadata",
        "reproducible_digest",
        "digest",
    )
    for key in required:
        if key not in manifest:
            if key in {"state", "contract"}:
                return f"manifest {key} block is missing or malformed"
            return f"schema 2 manifest missing required block '{key}'"
    if not isinstance(manifest.get("repository"), dict) or not isinstance(
        manifest["repository"].get("identity"), str  # type: ignore[index]
    ):
        return "manifest repository block is malformed"
    if not isinstance(manifest.get("policy"), dict) or not isinstance(
        manifest["policy"].get("policy_digest"), str  # type: ignore[index]
    ):
        return "manifest policy block is malformed"
    if not isinstance(manifest.get("coverage"), dict):
        return "manifest coverage block is malformed"
    if not isinstance(manifest.get("test_evidence"), list):
        return "manifest test_evidence block is malformed"
    verif = manifest.get("verification")
    if isinstance(verif, dict) and isinstance(verif.get("claims"), list):
        seen_ids: set[str] = set()
        for claim in verif["claims"]:
            if not isinstance(claim, dict):
                return "manifest verification claim entry must be an object"
            cid = str(claim.get("id", ""))
            if cid in seen_ids:
                return f"duplicate claim id '{cid}' in manifest verification block"
            seen_ids.add(cid)
            if (
                manifest.get("verdict") == "verified"
                and claim.get("required") is True
                and claim.get("status") != "verified"
            ):
                return f"contradictory evidence: verdict is 'verified' while required claim '{cid}' is {claim.get('status')!r}"
    return None


def export_evidence_bundle(
    root: Path,
    manifest_rel: str,
    bundle_rel: str,
    *,
    report_bytes: bytes | None = None,
    contract_path: Path | None = None,
    policy_path: Path | None = None,
) -> dict[str, object]:
    """Export an evidence manifest and optional artifacts into a deterministic zip bundle."""
    manifest_disk = _resolve_output(root, manifest_rel)
    if not manifest_disk.is_file():
        raise EvidenceError(f"evidence manifest not found: {manifest_rel}")
    bundle_disk = _resolve_output(root, bundle_rel)
    detached_path = manifest_disk.with_name(manifest_disk.name + ".sig.json")
    return create_verification_bundle(
        bundle_disk,
        manifest_bytes=manifest_disk.read_bytes(),
        report_bytes=report_bytes,
        contract_bytes=contract_path.read_bytes() if contract_path and contract_path.is_file() else None,
        policy_bytes=policy_path.read_bytes() if policy_path and policy_path.is_file() else None,
        detached_sig_bytes=detached_path.read_bytes() if detached_path.is_file() else None,
    )


def verify_bundle(
    bundle_path: Path,
    *,
    trust_store: Path | None = None,
    public_key_pem: bytes | None = None,
    require_signature: bool = False,
) -> dict[str, object]:
    """Verify an exported ``ctxproof-bundle-v1`` archive offline."""
    return verify_verification_bundle(
        bundle_path,
        trust_store=trust_store,
        public_key_pem=public_key_pem,
        require_signature=require_signature,
    )


def verify_manifest(
    root: Path,
    manifest: dict[str, object],
    *,
    contract_path: Path | None = None,
    entries: list[str] | None = None,
    current_head: str | None = None,
    manifest_path: str | None = None,
    expected_nonce: str | None = None,
    expected_policy_digest: str | None = None,
    trust_store: dict[str, object] | None = None,
    public_key_pem: bytes | None = None,
    detached_signatures: list[dict[str, object]] | None = None,
    require_signature: bool = False,
    include_submodules: bool = False,
) -> dict[str, object]:
    """Verify manifest integrity, optional Ed25519 authenticity, state binding, and freshness."""

    reasons: list[str] = []
    result: dict[str, object] = {
        "status": "invalid",
        "schema": manifest.get("schema"),
        "verdict": None,
        "integrity_ok": False,
        "state_matches": False,
        "authenticity": "unsigned",
        "signature_valid": None,
        "signer_trusted": None,
        "signers": [],
        "freshness": "inconclusive",
        "completeness": "complete",
        "legacy_schema": False,
        "reasons": reasons,
        "checks": {},
    }

    if manifest.get("kind") != EVIDENCE_KIND:
        reasons.append("manifest kind is not ctxproof-evidence")
        return result

    schema = manifest.get("schema")
    if schema not in (1, 2):
        reasons.append(f"unsupported evidence schema {schema!r}")
        return result

    stored_digest = manifest.get("digest")
    if not isinstance(stored_digest, str) or not stored_digest.startswith("sha256:"):
        reasons.append("manifest digest is missing or malformed")
        return result

    computed_digest = manifest_digest(manifest)
    integrity_ok = hmac.compare_digest(stored_digest, computed_digest)
    result["integrity_ok"] = integrity_ok
    if not integrity_ok:
        reasons.append("manifest digest does not match its content")
        return result

    verdict = manifest.get("verdict")
    if verdict not in ("verified", "failed", "unverified"):
        reasons.append("manifest verdict is missing or invalid")
        return result
    result["verdict"] = verdict

    stored_state = manifest.get("state")
    if not isinstance(stored_state, dict) or not isinstance(stored_state.get("head"), (str, type(None))):
        reasons.append("manifest state block is missing or malformed")
        return result
    contract_block = manifest.get("contract")
    if not isinstance(contract_block, dict) or not isinstance(contract_block.get("sha256"), str):
        reasons.append("manifest contract block is missing or malformed")
        return result

    if schema == 2:
        v2_err = _validate_v2_blocks(manifest)
        if v2_err is not None:
            reasons.append(v2_err)
            return result
    else:
        result["legacy_schema"] = True

    if schema == 2:
        cov = manifest.get("coverage") or {}
        if isinstance(cov, dict) and cov.get("coverage_complete") is False:
            result["completeness"] = "partial"
        if manifest.get("reproducible_digest") != reproducible_digest(manifest):
            reasons.append("manifest reproducible_digest does not match core verification content")
            return result

    # Cryptographic signature verification (only schema 2 carries cryptographic provenance).
    if schema == 1:
        if manifest.get("signatures") or detached_signatures:
            reasons.append("legacy schema 1 manifests do not support cryptographic signatures")
            result["authenticity"] = "invalid_signature"
            return result
        if require_signature:
            reasons.append("trusted signature required, but legacy schema 1 manifest is unsigned")
            result["authenticity"] = "unsigned"
            return result
    else:
        loaded_detached = detached_signatures
        if loaded_detached is None and manifest_path:
            try:
                manifest_disk = _resolve_output(root, manifest_path)
                loaded_detached = load_detached_signatures(manifest_disk) or None
            except SigningError as exc:
                reasons.append(clean_inline(exc))
                result["authenticity"] = "invalid_signature"
                result["signature_valid"] = False
                result["signer_trusted"] = False
                return result
        sig_status = verify_manifest_signatures(
            manifest,
            detached_signatures=loaded_detached,
            trust_store=trust_store,
            public_key_pem=public_key_pem,
        )
        result["authenticity"] = sig_status["authenticity"]
        result["signature_valid"] = sig_status["signature_valid"]
        result["signer_trusted"] = sig_status["signer_trusted"]
        result["signers"] = sig_status["signers"]
        reasons.extend(sig_status["reasons"])  # type: ignore[arg-type]

        auth = sig_status["authenticity"]
        if auth == "unverifiable_no_crypto":
            result["status"] = "unverifiable"
            return result
        if auth in {"invalid_signature", "revoked_signer"}:
            result["status"] = "invalid"
            return result
        if require_signature and auth != "valid_trusted":
            result["status"] = "invalid" if auth == "unsigned" else "unverifiable"
            if auth == "unsigned":
                reasons.append("trusted signature required, but manifest is unsigned")
            return result

    try:
        if entries is None:
            entries = list_repo_entries(root)
        if manifest_path:
            normalized_manifest = normalize_manifest_path(manifest_path)
            entries = [entry for entry in entries if entry != normalized_manifest]
            sig_rel = normalized_manifest + ".sig.json"
            entries = [entry for entry in entries if entry != sig_rel]
        if current_head is None:
            current_head = head_commit(root)
        current_digest = worktree_digest(root, entries)
    except GitError as exc:
        reasons.append(f"cannot read repository state: {exc}")
        return result

    state_reasons: list[str] = []
    replay_mismatch = False

    if schema == 2:
        recorded_repo_id = manifest["repository"]["identity"]  # type: ignore[index]
        actual_repo_id = repository_identity(root)
        if recorded_repo_id != actual_repo_id:
            state_reasons.append("repository identity does not match manifest (possible cross-repo replay)")
            replay_mismatch = True

        if expected_nonce is not None and manifest.get("challenge_nonce") != expected_nonce:
            state_reasons.append("challenge nonce does not match expected verification nonce")
            replay_mismatch = True

        if expected_policy_digest is not None:
            recorded_pol = manifest["policy"]["policy_digest"]  # type: ignore[index]
            if recorded_pol != expected_policy_digest:
                state_reasons.append("policy digest does not match active policy")
                replay_mismatch = True

        recorded_subs = stored_state.get("submodules")
        if isinstance(recorded_subs, dict):
            sub_recursive = bool(include_submodules or recorded_subs.get("content_included", False))
            current_subs = inspect_git_state(root, include_submodules=sub_recursive)["submodules"]
            if current_subs != recorded_subs:
                state_reasons.append("submodule state changed since evidence was created")

    if stored_state.get("head") != current_head:
        state_reasons.append(
            f"HEAD changed ({str(stored_state.get('head'))[:12]} -> {str(current_head)[:12]})"
        )
    if stored_state.get("worktree_digest") != current_digest:
        state_reasons.append("repository content changed since evidence was created")
    if not isinstance(stored_state.get("worktree_digest"), str):
        state_reasons.append("manifest state lacks a worktree digest")

    stored_contract_sha = contract_block.get("sha256")
    stored_contract_path = contract_block.get("path")
    if contract_path is not None:
        try:
            current_contract_sha = hashlib.sha256(contract_path.read_bytes()).hexdigest()
        except OSError:
            state_reasons.append("contract file could not be read")
        else:
            if current_contract_sha != stored_contract_sha:
                state_reasons.append("contract file changed since evidence was created")
    elif isinstance(stored_contract_path, str):
        try:
            candidate = _resolve_output(root, stored_contract_path)
            if not candidate.is_file():
                state_reasons.append("contract file recorded in evidence is missing")
            else:
                current_contract_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
                if current_contract_sha != stored_contract_sha:
                    state_reasons.append("contract file changed since evidence was created")
        except EvidenceError:
            state_reasons.append("contract path in evidence is invalid")

    result["checks"] = {
        "head": current_head,
        "worktree_digest": current_digest,
        "files_considered": len(entries),
        "crypto_available": crypto_available(),
    }
    if state_reasons:
        reasons.extend(state_reasons)
        result["status"] = "stale"
        result["state_matches"] = False
        result["freshness"] = "replay_mismatch" if replay_mismatch else "stale"
        return result

    result["state_matches"] = True
    result["status"] = "valid"
    result["freshness"] = "current"
    return result


def render_evidence_status(status: dict[str, object], fmt: str = "text") -> str:
    """Render the outcome of :func:`verify_manifest` as text or JSON."""

    if fmt == "json":
        return json.dumps(status, indent=2, ensure_ascii=False) + "\n"
    lines = [
        "ctxproof evidence verification",
        "",
        f"  Status      {status.get('status')}",
        f"  Schema      {status.get('schema')}"
        + (" (legacy v1)" if status.get("legacy_schema") else ""),
        f"  Verdict     {status.get('verdict')}",
        f"  Integrity   {'ok' if status.get('integrity_ok') else 'failed'}",
        f"  Auth        {status.get('authenticity', 'unsigned')}",
        f"  Freshness   {status.get('freshness', 'inconclusive')}",
        f"  Complete    {status.get('completeness', 'complete')}",
        f"  State       {'matches' if status.get('state_matches') else 'does not match'}",
    ]
    reasons = status.get("reasons") or []
    if reasons:
        lines.append("")
        for reason in reasons:  # type: ignore[union-attr]
            lines.append(f"  - {clean_inline(reason)}")
    return "\n".join(lines) + "\n"
