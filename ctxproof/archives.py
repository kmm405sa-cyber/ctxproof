"""Safe archive inspection and reproducible cryptographic verification bundle helpers.

Protects against zip-slip traversal, spoofed uncompressed size headers (zip
bombs), embedded symlink archive members, duplicate member names, and excessive
resource consumption when reading or verifying offline evidence bundles.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path, PurePosixPath

from .budgets import parse_json_bounded
from .paths import has_unsafe_path_shape
from .signing import crypto_available, verify_manifest_signatures

BUNDLE_SCHEMA = 1
BUNDLE_FORMAT = "ctxproof-bundle-v1"
_REPRODUCIBLE_ZIP_DT = (2020, 1, 1, 0, 0, 0)
_CHUNK = 65_536


class ArchiveSecurityError(Exception):
    """Raised when an archive violates path, symlink, size, or integrity limits."""


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def _validate_member_name(name: str) -> str:
    if not name or "\\" in name or name.startswith("/"):
        raise ArchiveSecurityError(f"unsafe archive entry path: {name!r}")
    if has_unsafe_path_shape(name):
        raise ArchiveSecurityError(f"unsafe or reserved archive entry path: {name!r}")
    pure = PurePosixPath(name)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise ArchiveSecurityError(f"traversal or invalid segment in archive path: {name!r}")
    return pure.as_posix()


def validate_zip_archive(
    archive_path: Path,
    *,
    max_entries: int = 256,
    max_total_bytes: int = 32 * 1024 * 1024,
    max_entry_bytes: int = 8 * 1024 * 1024,
    max_compression_ratio: float = 100.0,
) -> dict[str, bytes]:
    """Read and validate zip archive contents safely into bounded memory."""

    if not archive_path.is_file() or archive_path.is_symlink():
        raise ArchiveSecurityError(f"archive must be a regular non-symlink file: {archive_path}")

    members: dict[str, bytes] = {}
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise ArchiveSecurityError(
                    f"archive contains {len(infos)} entries, exceeding limit of {max_entries}"
                )
            for info in infos:
                if not info.filename:
                    raise ArchiveSecurityError("archive contains an empty member filename")
                if info.is_dir():
                    continue
                if _is_zip_symlink(info):
                    raise ArchiveSecurityError(f"archive contains disallowed symlink entry: {info.filename!r}")
                clean_name = _validate_member_name(info.filename)
                if clean_name in members:
                    raise ArchiveSecurityError(f"duplicate archive member: {clean_name!r}")
                if info.file_size > max_entry_bytes:
                    raise ArchiveSecurityError(
                        f"archive entry {clean_name!r} header declares {info.file_size} bytes (> {max_entry_bytes})"
                    )

                buf = bytearray()
                with zf.open(info, "r") as handle:
                    while True:
                        chunk = handle.read(_CHUNK)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > max_entry_bytes:
                            raise ArchiveSecurityError(
                                f"archive entry {clean_name!r} exceeded decompressed limit of {max_entry_bytes} bytes"
                            )
                actual_size = len(buf)
                total_uncompressed += actual_size
                if total_uncompressed > max_total_bytes:
                    raise ArchiveSecurityError(
                        f"archive total decompressed size exceeded {max_total_bytes} bytes"
                    )
                if actual_size > 65_536:
                    comp_size = max(1, info.compress_size)
                    ratio = actual_size / comp_size
                    if ratio > max_compression_ratio:
                        raise ArchiveSecurityError(
                            f"archive entry {clean_name!r} compression ratio {ratio:.1f}x exceeds {max_compression_ratio:.1f}x limit"
                        )
                members[clean_name] = bytes(buf)
    except zipfile.BadZipFile as exc:
        raise ArchiveSecurityError(f"malformed zip archive: {exc}") from exc

    return members


def safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_entries: int = 256,
    max_total_bytes: int = 32 * 1024 * 1024,
    max_entry_bytes: int = 8 * 1024 * 1024,
    max_compression_ratio: float = 100.0,
) -> list[Path]:
    """Validate an archive safely and write verified files inside ``dest_dir``."""

    members = validate_zip_archive(
        archive_path,
        max_entries=max_entries,
        max_total_bytes=max_total_bytes,
        max_entry_bytes=max_entry_bytes,
        max_compression_ratio=max_compression_ratio,
    )
    resolved_dest = os.path.realpath(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for rel, data in sorted(members.items()):
        target = dest_dir / rel
        resolved_target = os.path.realpath(target)
        if os.path.commonpath([resolved_dest, resolved_target]) != resolved_dest:
            raise ArchiveSecurityError(f"destination escape rejected for {rel!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written.append(target)
    return written


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_verification_bundle(
    bundle_path: Path,
    *,
    manifest_bytes: bytes,
    report_bytes: bytes | None = None,
    contract_bytes: bytes | None = None,
    policy_bytes: bytes | None = None,
    detached_sig_bytes: bytes | None = None,
) -> dict[str, object]:
    """Create a deterministic offline verification ``.zip`` bundle."""

    entries: dict[str, bytes] = {"manifest.json": manifest_bytes}
    if detached_sig_bytes is not None:
        entries["manifest.json.sig.json"] = detached_sig_bytes
    if report_bytes is not None:
        entries["report.json"] = report_bytes
    if contract_bytes is not None:
        entries["contract.toml"] = contract_bytes
    if policy_bytes is not None:
        entries["policy.toml"] = policy_bytes

    checksums = {name: "sha256:" + _sha256_bytes(blob) for name, blob in sorted(entries.items())}
    bundle_index = {
        "schema": BUNDLE_SCHEMA,
        "format": BUNDLE_FORMAT,
        "files": checksums,
    }
    entries["bundle.json"] = (
        json.dumps(bundle_index, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, blob in sorted(entries.items()):
            info = zipfile.ZipInfo(filename=name, date_time=_REPRODUCIBLE_ZIP_DT)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, blob)

    raw_bundle = bundle_path.read_bytes()
    return {
        "bundle_path": str(bundle_path),
        "bundle_sha256": _sha256_bytes(raw_bundle),
        "files": sorted(entries),
        "checksums": checksums,
    }


def verify_verification_bundle(
    bundle_path: Path,
    *,
    trust_store: Path | None = None,
    public_key_pem: bytes | None = None,
    require_signature: bool = False,
) -> dict[str, object]:
    """Perform offline structural, digest, and signature verification on a bundle."""

    from .evidence import manifest_digest, reproducible_digest

    members = validate_zip_archive(bundle_path)
    if "bundle.json" not in members or "manifest.json" not in members:
        raise ArchiveSecurityError("bundle must contain both 'bundle.json' and 'manifest.json'")

    index_obj = parse_json_bounded(members["bundle.json"].decode("utf-8"), label="bundle.json")
    if not isinstance(index_obj, dict) or index_obj.get("schema") != BUNDLE_SCHEMA or index_obj.get("format") != BUNDLE_FORMAT:
        raise ArchiveSecurityError("unsupported or malformed bundle index")

    recorded = index_obj.get("files")
    if not isinstance(recorded, dict):
        raise ArchiveSecurityError("bundle index missing 'files' checksum table")

    reasons: list[str] = []
    checksums_ok = True
    for name, expected in recorded.items():
        if name not in members:
            checksums_ok = False
            reasons.append(f"bundle entry {name!r} is missing")
            continue
        actual = "sha256:" + _sha256_bytes(members[name])
        if actual != expected:
            checksums_ok = False
            reasons.append(f"bundle entry {name!r} checksum mismatch")

    manifest_obj = parse_json_bounded(members["manifest.json"].decode("utf-8"), label="manifest.json")
    if not isinstance(manifest_obj, dict):
        raise ArchiveSecurityError("bundle manifest.json must decode to a JSON object")

    stored_digest = manifest_obj.get("digest")
    manifest_integrity_ok = (
        isinstance(stored_digest, str) and stored_digest == manifest_digest(manifest_obj)
    )
    if not manifest_integrity_ok:
        reasons.append("manifest integrity digest mismatch")

    if manifest_obj.get("schema") == 2 and manifest_obj.get("reproducible_digest") != reproducible_digest(manifest_obj):
        manifest_integrity_ok = False
        reasons.append("manifest reproducible_digest mismatch")

    detached: list[dict[str, object]] | None = None
    if "manifest.json.sig.json" in members:
        sig_obj = parse_json_bounded(
            members["manifest.json.sig.json"].decode("utf-8"), label="manifest.json.sig.json"
        )
        if isinstance(sig_obj, dict) and isinstance(sig_obj.get("signatures"), list):
            detached = [s for s in sig_obj["signatures"] if isinstance(s, dict)]

    sig_status = verify_manifest_signatures(
        manifest_obj,
        detached_signatures=detached,
        trust_store=trust_store,
        public_key_pem=public_key_pem,
    )
    reasons.extend(sig_status["reasons"])  # type: ignore[arg-type]

    auth = str(sig_status["authenticity"])
    valid = checksums_ok and manifest_integrity_ok
    if auth in {"invalid_signature", "revoked_signer"}:
        valid = False
    if require_signature and auth != "valid_trusted":
        valid = False
        if auth == "unsigned":
            reasons.append("bundle policy requires a valid trusted signature, but manifest is unsigned")

    return {
        "valid": valid,
        "format": BUNDLE_FORMAT,
        "bundle_sha256": _sha256_bytes(bundle_path.read_bytes()),
        "checksums_ok": checksums_ok,
        "manifest_integrity_ok": manifest_integrity_ok,
        "authenticity": auth,
        "signature_valid": sig_status["signature_valid"],
        "signer_trusted": sig_status["signer_trusted"],
        "signers": sig_status["signers"],
        "crypto_available": crypto_available(),
        "files": sorted(members),
        "verdict": manifest_obj.get("verdict"),
        "reasons": reasons,
    }
