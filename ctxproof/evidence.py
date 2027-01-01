"""Content-addressed, state-bound verification evidence manifests.

Evidence binds a task contract (by SHA-256), its deterministic claim verdicts,
the scan summary, and the repository state (HEAD commit, a digest of every
tracked and untracked non-ignored file, and a digest of the change set) into a
single JSON document with a self-digest.

The self-digest detects corruption and unintentional edits. It is **not** a
cryptographic signature and does not prove who produced the manifest; signing
is intentionally out of scope for the zero-dependency core.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path, PurePosixPath

from . import __version__
from .agent import Contract, VerificationResult
from .gitio import GitError, head_commit, list_repo_entries
from .model import ChangeSet, EVIDENCE_SCHEMA_VERSION, Report
from .textsafe import clean_inline

EVIDENCE_KIND = "ctxproof-evidence"
DEFAULT_EVIDENCE_PATH = ".ctxproof/evidence.json"
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
_CHUNK = 1024 * 1024


class EvidenceError(Exception):
    """Raised when an evidence manifest cannot be created, read or parsed."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def manifest_digest(payload: dict) -> str:
    """Return ``sha256:<hex>`` over the canonical JSON of ``payload`` without ``digest``."""

    body = {key: value for key, value in payload.items() if key != "digest"}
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
    """Hash the type and content of every repository entry without escaping ``root``.

    Symlinks are hashed by link target and never followed. Files whose real path
    escapes the repository are represented by an ``escape`` marker instead of
    being read. Deleted tracked files are represented by a ``missing`` marker.
    """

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
                # Submodule or directory entry: bind the path, not its contents.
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

    normalized = rel.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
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
) -> dict[str, object]:
    """Return the state binding stored in and checked against an evidence manifest.

    The evidence manifest's own path is excluded so writing the manifest does
    not invalidate the state it records.
    """

    entries = _state_entries(root, exclude_paths)
    return {
        "head": head_commit(root),
        "worktree_digest": worktree_digest(root, entries),
        "diff_mode": changes.mode,
        "diff_label": changes.label,
        "diff_sha256": diff_digest(changes),
        "files_considered": len(entries),
    }


def _contract_relative_path(root: Path, contract_path: Path | None) -> str | None:
    if contract_path is None:
        return None
    try:
        relative = contract_path.resolve().relative_to(Path(root).resolve())
    except (ValueError, OSError):
        return None
    return relative.as_posix()


def build_manifest(
    root: Path,
    contract: Contract,
    report: Report,
    verification: VerificationResult,
    *,
    evidence_path: str | None = None,
) -> dict[str, object]:
    """Assemble a deterministic evidence manifest for a verified contract."""

    exclude_paths = (evidence_path,) if evidence_path else ()
    state = compute_state(root, report.changes, exclude_paths=exclude_paths)
    payload: dict[str, object] = {
        "schema": EVIDENCE_SCHEMA_VERSION,
        "kind": EVIDENCE_KIND,
        "tool": {"name": "ctxproof", "version": __version__},
        "repository": root.name or "repository",
        "state": state,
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


def write_manifest(root: Path, rel: str, payload: dict[str, object]) -> Path:
    """Write a manifest atomically (temp file + replace) inside the repository."""

    path = _resolve_output(root, rel)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_name: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # mkstemp creates an unpredictable file atomically (O_EXCL), so a
        # pre-planted symlink at a predictable temporary path cannot redirect
        # the write outside the repository.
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
    """Read an evidence manifest from a repo-relative path."""

    path = _resolve_output(root, rel)
    if not path.is_file():
        raise EvidenceError(f"evidence manifest not found: {rel}")
    try:
        if path.stat().st_size > MAX_EVIDENCE_BYTES:
            raise EvidenceError(f"evidence manifest is larger than {MAX_EVIDENCE_BYTES} bytes")
        data = json.loads(path.read_text(encoding="utf-8"))
    except EvidenceError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"cannot read evidence manifest {rel}: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError("evidence manifest must be a JSON object")
    return data


def verify_manifest(
    root: Path,
    manifest: dict[str, object],
    *,
    contract_path: Path | None = None,
    entries: list[str] | None = None,
    current_head: str | None = None,
    manifest_path: str | None = None,
) -> dict[str, object]:
    """Check manifest integrity and whether it still matches the repository state.

    Returns a dictionary with ``status`` (``valid``, ``stale`` or ``invalid``),
    ``verdict``, ``integrity_ok``, ``state_matches``, ``reasons`` and check details.
    """

    reasons: list[str] = []
    result: dict[str, object] = {
        "status": "invalid",
        "verdict": None,
        "integrity_ok": False,
        "state_matches": False,
        "reasons": reasons,
        "checks": {},
    }

    if manifest.get("kind") != EVIDENCE_KIND:
        reasons.append("manifest kind is not ctxproof-evidence")
        return result
    if manifest.get("schema") != EVIDENCE_SCHEMA_VERSION:
        reasons.append(f"unsupported evidence schema {manifest.get('schema')!r}")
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

    try:
        if entries is None:
            entries = list_repo_entries(root)
        if manifest_path:
            normalized_manifest = normalize_manifest_path(manifest_path)
            entries = [entry for entry in entries if entry != normalized_manifest]
        if current_head is None:
            current_head = head_commit(root)
        current_digest = worktree_digest(root, entries)
    except GitError as exc:
        reasons.append(f"cannot read repository state: {exc}")
        return result

    state_reasons: list[str] = []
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
    }
    if state_reasons:
        reasons.extend(state_reasons)
        result["status"] = "stale"
        result["state_matches"] = False
        return result
    result["state_matches"] = True
    result["status"] = "valid"
    return result


def render_evidence_status(status: dict[str, object], fmt: str = "text") -> str:
    """Render the outcome of :func:`verify_manifest` as text or JSON."""

    if fmt == "json":
        return json.dumps(status, indent=2, ensure_ascii=False) + "\n"
    lines = [
        "ctxproof evidence verification",
        "",
        f"  Status      {status.get('status')}",
        f"  Verdict     {status.get('verdict')}",
        f"  Integrity   {'ok' if status.get('integrity_ok') else 'failed'}",
        f"  State       {'matches' if status.get('state_matches') else 'does not match'}",
    ]
    reasons = status.get("reasons") or []
    if reasons:
        lines.append("")
        for reason in reasons:  # type: ignore[union-attr]
            lines.append(f"  - {clean_inline(reason)}")
    return "\n".join(lines) + "\n"
