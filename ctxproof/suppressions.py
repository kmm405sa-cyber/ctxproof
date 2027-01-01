"""Finding suppression: justified config rules and fingerprint baselines."""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path, PurePosixPath

from .config import Config, ConfigError
from .model import Finding, SuppressedFinding

BASELINE_SCHEMA_VERSION = 1
DEFAULT_BASELINE_PATH = ".ctxproof-baseline.json"
MAX_BASELINE_BYTES = 8 * 1024 * 1024
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{16}$")


class BaselineError(ConfigError):
    """Raised when a baseline file is missing, unreadable or malformed."""


def normalize_baseline_path(rel: str) -> str:
    """Validate and normalize a repository-relative baseline path."""

    normalized = rel.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    pure = PurePosixPath(normalized)
    if not normalized or not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        raise BaselineError(f"baseline path must be relative to the repository: {rel}")
    if any(part in {"..", ""} for part in pure.parts):
        raise BaselineError(f"baseline path must not contain '..': {rel}")
    return pure.as_posix()


def _contained(root: Path, rel: str) -> Path:
    normalized = normalize_baseline_path(rel)
    pure = PurePosixPath(normalized)
    root_real = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root_real, *pure.parts))
    try:
        if os.path.commonpath([root_real, target]) != root_real or os.path.normcase(target) == os.path.normcase(root_real):
            raise BaselineError(f"baseline path escapes the repository: {rel}")
    except ValueError as exc:
        raise BaselineError(f"baseline path escapes the repository: {rel}") from exc
    return Path(target)


def resolve_baseline_path(root: Path, rel: str) -> Path:
    """Return the contained absolute path for a repository-relative baseline."""

    return _contained(root, rel)


def baseline_payload(findings: list[Finding]) -> dict[str, object]:
    """Build the deterministic JSON document stored in a baseline file."""

    return {
        "schema": BASELINE_SCHEMA_VERSION,
        "tool": "ctxproof",
        "findings": [
            {
                "fingerprint": finding.fingerprint,
                "rule": finding.rule,
                "file": finding.file,
                "line": finding.line,
                "message": finding.message,
            }
            for finding in sorted(findings, key=lambda item: item.sort_key())
        ],
    }


def write_baseline(root: Path, rel: str, findings: list[Finding]) -> tuple[Path, dict[str, object]]:
    """Write a baseline file and return its path and payload."""

    path = _contained(root, rel)
    payload = baseline_payload(findings)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        raise BaselineError(f"cannot write baseline {rel}: {exc}") from exc
    return path, payload


def load_baseline(root: Path, rel: str) -> dict[str, str]:
    """Load a baseline file and return ``fingerprint -> description``."""

    path = _contained(root, rel)
    if not path.is_file():
        raise BaselineError(f"baseline file not found: {rel}")
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise BaselineError(f"baseline file is larger than {MAX_BASELINE_BYTES} bytes: {rel}")
        data = json.loads(path.read_text(encoding="utf-8"))
    except BaselineError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {rel}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA_VERSION:
        raise BaselineError(
            f"unsupported baseline format in {rel} (expected schema {BASELINE_SCHEMA_VERSION})"
        )
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise BaselineError(f"invalid baseline {rel}: 'findings' must be a list")
    result: dict[str, str] = {}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise BaselineError(f"invalid baseline {rel}: findings[{index}] must be an object")
        fingerprint = entry.get("fingerprint")
        if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.match(fingerprint):
            raise BaselineError(f"invalid baseline {rel}: findings[{index}] has an invalid fingerprint")
        rule = entry.get("rule") if isinstance(entry.get("rule"), str) else "?"
        file = entry.get("file") if isinstance(entry.get("file"), str) else "repository"
        result.setdefault(fingerprint, f"{rule} at {file}")
    return result


def expired_suppression_count(config: Config, today: _dt.date | None = None) -> int:
    return sum(1 for item in config.suppressions if item.is_expired(today))


def apply_suppressions(
    findings: list[Finding],
    config: Config,
    root: Path,
    *,
    baseline_path: str | None = None,
    today: _dt.date | None = None,
) -> tuple[list[Finding], list[SuppressedFinding]]:
    """Split ``findings`` into active and suppressed lists.

    Precedence: first matching non-expired config suppression, then baseline.
    Expired config suppressions are ignored. A configured or requested baseline
    is loaded even when there are no findings so misconfiguration is surfaced.
    """

    baseline_rel = baseline_path if baseline_path is not None else config.baseline
    baseline: dict[str, str] | None = None
    if baseline_rel is not None:
        baseline = load_baseline(root, baseline_rel)

    active: list[Finding] = []
    suppressed: list[SuppressedFinding] = []
    for finding in findings:
        match = None
        for rule_suppression in config.suppressions:
            if rule_suppression.is_expired(today):
                continue
            if rule_suppression.matches(finding):
                match = rule_suppression
                break
        if match is not None:
            suppressed.append(
                SuppressedFinding(finding=finding, source="config", reason=match.reason)
            )
            continue
        if baseline is not None and finding.fingerprint in baseline:
            suppressed.append(
                SuppressedFinding(
                    finding=finding,
                    source="baseline",
                    reason="matched baseline entry",
                )
            )
            continue
        active.append(finding)
    return active, suppressed
