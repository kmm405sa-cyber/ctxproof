"""Configuration loading for ``.ctxproof.toml``."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .catalog import RULES

CONFIG_FILENAME = ".ctxproof.toml"

DEFAULT_CONFIG_TEMPLATE = """# ctxproof configuration
# Rule IDs listed in ignore are skipped. Run `ctxproof rules` to list all IDs.
# Exclude patterns are shell-style globs matched against repository paths.

[ctxproof]
ignore = []
exclude = []
max_files = 15
max_lines = 400
"""


class ConfigError(Exception):
    """Raised when a configuration file is malformed or invalid."""


@dataclass(frozen=True)
class Config:
    """Resolved configuration for a run."""

    ignore: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    max_files: int = 15
    max_lines: int = 400


_ALLOWED_KEYS = frozenset({"ignore", "exclude", "max_files", "max_lines"})


def normalize_exclude(pattern: str) -> str:
    """Normalize one exclude pattern: POSIX separators, ``./`` prefix, directory suffix."""

    normalized = pattern.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized.endswith("/"):
        normalized += "*"
    return normalized


def load_config(root: Path | None = None, explicit: str | None = None) -> Config:
    """Load configuration from ``explicit`` or ``root/.ctxproof.toml``.

    A missing default file yields the default configuration. An explicitly
    requested file that does not exist is an error.
    """

    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {path}")
    elif root is not None:
        path = Path(root) / CONFIG_FILENAME
        if not path.is_file():
            return Config()
    else:
        return Config()

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc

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

    return Config(
        ignore=ignore,
        exclude=exclude,
        max_files=max_files,
        max_lines=max_lines,
    )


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
