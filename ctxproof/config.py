"""Configuration loading for ``.ctxproof.toml`` (schema version 2, additive to 1.x)."""

from __future__ import annotations

import datetime as _dt
import fnmatch
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Mapping

from .catalog import RULES
from .paths import posix
from .profiles import ProfileError, get_profile, validate_fail_on

CONFIG_FILENAME = ".ctxproof.toml"
CONFIG_SCHEMA_VERSION = 2
MAX_CONFIG_BYTES = 1024 * 1024

DEFAULT_CONFIG_TEMPLATE = """# ctxproof configuration (schema 2; all keys from 1.x remain valid)
# Rule IDs listed in ignore are skipped. Run `ctxproof rules` to list all IDs.
# Exclude patterns are shell-style globs matched against repository paths.
# profile: default | strict | security | lightweight
# Precedence: CLI flags > CTXPROOF_PROFILE / CTXPROOF_FAIL_ON > this file > profile defaults.

[ctxproof]
ignore = []
exclude = []
max_files = 15
max_lines = 400
# profile = "default"
# fail_on = "error"
# baseline = ".ctxproof-baseline.json"

# Suppress a specific finding with a documented, reviewable reason.
# [[ctxproof.suppress]]
# rule = "DOC003"
# path = "legacy/*"            # optional glob (omit to match any path, including repository-level findings)
# fingerprint = "0123456789abcdef"  # optional, from JSON output
# reason = "Legacy module scheduled for removal in Q3"
# expires = "2027-12-31"       # optional ISO date; after this date the suppression no longer applies
"""


class ConfigError(Exception):
    """Raised when a configuration file is malformed or invalid."""


@dataclass(frozen=True)
class Suppression:
    """A justified, optionally time-limited suppression of matching findings."""

    rule: str
    reason: str
    path: str | None = None
    fingerprint: str | None = None
    expires: str | None = None

    def is_expired(self, today: _dt.date | None = None) -> bool:
        if self.expires is None:
            return False
        current = today or _dt.date.today()
        return current > _dt.date.fromisoformat(self.expires)

    def matches(self, finding) -> bool:
        if finding.rule != self.rule:
            return False
        if self.path is not None:
            if finding.file is None:
                return False
            if not fnmatch.fnmatch(posix(finding.file), self.path):
                return False
        if self.fingerprint is not None and finding.fingerprint != self.fingerprint:
            return False
        return True


@dataclass(frozen=True)
class Config:
    """Resolved configuration for a run."""

    ignore: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    max_files: int = 15
    max_lines: int = 400
    profile: str = "default"
    fail_on: str | None = None
    baseline: str | None = None
    suppressions: tuple[Suppression, ...] = ()


_ALLOWED_KEYS = frozenset(
    {
        "ignore",
        "exclude",
        "max_files",
        "max_lines",
        "profile",
        "fail_on",
        "baseline",
        "suppress",
    }
)
_SUPPRESSION_KEYS = frozenset({"rule", "reason", "path", "fingerprint", "expires"})
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{16}$")


def normalize_exclude(pattern: str) -> str:
    """Normalize one exclude pattern: POSIX separators, ``./`` prefix, directory suffix."""

    normalized = pattern.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized.endswith("/"):
        normalized += "*"
    return normalized


def _normalize_relative_path(value: str, *, field: str, path: Path | None) -> str:
    """Normalize a repository-relative path and reject absolute or escaping values."""

    where = f"{path}: " if path is not None else ""
    normalized = value.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    pure = PurePosixPath(normalized)
    if not normalized or not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        raise ConfigError(f"{where}'{field}' must be a relative path inside the repository")
    if any(part in {"..", ""} for part in pure.parts):
        raise ConfigError(f"{where}'{field}' must not contain '..' or empty segments")
    return pure.as_posix()


def load_config(
    root: Path | None = None,
    explicit: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Config:
    """Load configuration from ``explicit``, ``CTXPROOF_CONFIG`` or ``root/.ctxproof.toml``.

    A missing default file yields the default configuration. An explicitly
    requested file that does not exist is an error. Environment variables
    ``CTXPROOF_PROFILE`` and ``CTXPROOF_FAIL_ON`` override values from the file.
    """

    import os

    environment = os.environ if env is None else env
    if explicit is None:
        env_config = (environment.get("CTXPROOF_CONFIG") or "").strip()
        if env_config:
            explicit = env_config

    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {path}")
    elif root is not None:
        path = Path(root) / CONFIG_FILENAME
        if not path.is_file():
            return _apply_env(Config(), environment)
    else:
        return _apply_env(Config(), environment)

    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(
                f"config file {path} is larger than {MAX_CONFIG_BYTES} bytes"
            )
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except ConfigError:
        raise
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc

    unknown_top = sorted(set(data) - {"schema", "ctxproof"})
    if unknown_top:
        raise ConfigError(f"{path}: unknown top-level key(s): {', '.join(unknown_top)}")

    section = data.get("ctxproof", {})
    if not isinstance(section, dict):
        raise ConfigError(f"{path}: [ctxproof] must be a table")

    unknown = sorted(set(section) - _ALLOWED_KEYS)
    if unknown:
        raise ConfigError(f"{path}: unknown key(s) in [ctxproof]: {', '.join(unknown)}")

    raw_ignore = _string_list(section, "ignore", path)
    ignore = tuple(item.strip().upper() for item in raw_ignore)
    unknown_rules = sorted(rule for rule in ignore if rule not in RULES)
    if unknown_rules:
        raise ConfigError(f"{path}: unknown rule ID(s) in ignore: {', '.join(unknown_rules)}")

    raw_exclude = _string_list(section, "exclude", path)
    exclude = tuple(normalize_exclude(item) for item in raw_exclude)
    max_files = _positive_int(section, "max_files", 15, path)
    max_lines = _positive_int(section, "max_lines", 400, path)

    if "schema" in data and data["schema"] not in (1, 2):
        raise ConfigError(f"{path}: unsupported config schema {data['schema']!r} (supported: 1, 2)")

    profile = _profile_name(section, path)
    fail_on = _fail_on_value(section, path)
    baseline = _baseline_value(section, path)
    suppressions = _parse_suppressions(section, path)

    config = Config(
        ignore=ignore,
        exclude=exclude,
        max_files=max_files,
        max_lines=max_lines,
        profile=profile,
        fail_on=fail_on,
        baseline=baseline,
        suppressions=suppressions,
    )
    return _apply_env(config, environment)


def config_digest(config: Config) -> str:
    """Return deterministic SHA-256 over a resolved configuration."""

    import hashlib
    import json

    payload = {
        "ignore": list(config.ignore),
        "exclude": list(config.exclude),
        "max_files": config.max_files,
        "max_lines": config.max_lines,
        "profile": config.profile,
        "fail_on": config.fail_on,
        "baseline": config.baseline,
        "suppressions": [
            {
                "rule": s.rule,
                "reason": s.reason,
                "path": s.path,
                "fingerprint": s.fingerprint,
                "expires": s.expires,
            }
            for s in config.suppressions
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _apply_env(config: Config, env: Mapping[str, str]) -> Config:
    updates: dict[str, object] = {}
    env_profile = (env.get("CTXPROOF_PROFILE") or "").strip()
    if env_profile:
        try:
            get_profile(env_profile)
        except ProfileError as exc:
            raise ConfigError(f"CTXPROOF_PROFILE: {exc}") from exc
        updates["profile"] = env_profile
    env_fail_on = (env.get("CTXPROOF_FAIL_ON") or "").strip().lower()
    if env_fail_on:
        if env_fail_on not in ("error", "warning", "info", "never"):
            raise ConfigError(
                f"CTXPROOF_FAIL_ON: invalid value '{env_fail_on}' "
                "(choose from: error, warning, info, never)"
            )
        updates["fail_on"] = env_fail_on
    if not updates:
        return config
    from dataclasses import replace

    return replace(config, **updates)


def _profile_name(section: dict, path: Path) -> str:
    value = section.get("profile", "default")
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{path}: 'profile' must be a non-empty string")
    name = value.strip()
    try:
        get_profile(name)
    except ProfileError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return name


def _fail_on_value(section: dict, path: Path) -> str | None:
    if "fail_on" not in section:
        return None
    value = section["fail_on"]
    if not isinstance(value, str):
        raise ConfigError(f"{path}: 'fail_on' must be a string")
    try:
        return validate_fail_on(value.strip())
    except ProfileError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _baseline_value(section: dict, path: Path) -> str | None:
    if "baseline" not in section:
        return None
    value = section["baseline"]
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{path}: 'baseline' must be a non-empty relative path")
    return _normalize_relative_path(value, field="baseline", path=path)


def _parse_suppressions(section: dict, path: Path) -> tuple[Suppression, ...]:
    raw = section.get("suppress", [])
    if not isinstance(raw, list):
        raise ConfigError(f"{path}: 'suppress' must be an array of tables ([[ctxproof.suppress]])")
    parsed: list[Suppression] = []
    for index, item in enumerate(raw, start=1):
        where = f"{path}: suppress[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be a table")
        unknown = sorted(set(item) - _SUPPRESSION_KEYS)
        if unknown:
            raise ConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")
        rule = item.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            raise ConfigError(f"{where}: 'rule' is required")
        rule_id = rule.strip().upper()
        if rule_id not in RULES:
            raise ConfigError(f"{where}: unknown rule ID '{rule_id}'")
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ConfigError(f"{where}: 'reason' is required and must be non-empty")
        reason_clean = " ".join(reason.split())
        if len(reason_clean) > 240:
            raise ConfigError(f"{where}: 'reason' must be at most 240 characters")
        suppression_path: str | None = None
        if "path" in item:
            raw_path = item["path"]
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ConfigError(f"{where}: 'path' must be a non-empty glob string")
            suppression_path = normalize_exclude(raw_path)
        fingerprint: str | None = None
        if "fingerprint" in item:
            raw_fp = item["fingerprint"]
            if not isinstance(raw_fp, str) or not _FINGERPRINT_RE.match(raw_fp.strip().lower()):
                raise ConfigError(f"{where}: 'fingerprint' must be 16 hexadecimal characters")
            fingerprint = raw_fp.strip().lower()
        expires: str | None = None
        if "expires" in item:
            raw_exp = item["expires"]
            if not isinstance(raw_exp, str) or not raw_exp.strip():
                raise ConfigError(f"{where}: 'expires' must be an ISO date (YYYY-MM-DD)")
            try:
                parsed_date = _dt.date.fromisoformat(raw_exp.strip())
            except ValueError as exc:
                raise ConfigError(f"{where}: 'expires' must be an ISO date (YYYY-MM-DD)") from exc
            expires = parsed_date.isoformat()
        parsed.append(
            Suppression(
                rule=rule_id,
                reason=reason_clean,
                path=suppression_path,
                fingerprint=fingerprint,
                expires=expires,
            )
        )
    return tuple(parsed)


def _string_list(section: dict, key: str, path: Path) -> list[str]:
    value = section.get(key, [])
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise ConfigError(f"{path}: '{key}' must be a list of non-empty strings")
    return value


def _positive_int(section: dict, key: str, default: int, path: Path) -> int:
    value = section.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{path}: '{key}' must be a positive integer")
    return value
