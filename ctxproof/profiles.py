"""Rule profiles: named rule selections with optional default failure thresholds."""

from __future__ import annotations

from dataclasses import dataclass

from .catalog import RULES

FAIL_ON_CHOICES: tuple[str, ...] = ("error", "warning", "info", "never")


class ProfileError(ValueError):
    """Raised when a profile name or failure threshold is invalid."""


@dataclass(frozen=True)
class Profile:
    """A named subset of rules and an optional default failure threshold."""

    name: str
    description: str
    ignore_rules: tuple[str, ...] = ()
    fail_on: str | None = None


_SECURITY_RULES = frozenset(
    {
        "SP001",
        "SP002",
        "SP003",
        "SEC001",
        "SEC002",
        "DEP001",
        "TST002",
        "TST003",
        "QLT001",
        "AST001",
    }
)
_LIGHTWEIGHT_RULES = frozenset(
    {
        "SP001",
        "SP002",
        "SEC001",
        "SEC002",
        "QLT001",
        "AST001",
        "DOC001",
        "REPO001",
    }
)


_ROT_RULES = frozenset({"ROT001", "ROT002", "ROT003", "ROT004"})


def _ignoring(enabled: frozenset[str]) -> tuple[str, ...]:
    unknown = enabled - set(RULES)
    if unknown:  # pragma: no cover - development guard
        raise RuntimeError(f"profile references unknown rules: {sorted(unknown)}")
    ignored = {rule_id for rule_id in RULES if rule_id not in enabled}
    ignored.update(_ROT_RULES - enabled)
    return tuple(sorted(ignored))


PROFILES: dict[str, Profile] = {
    "default": Profile(
        "default",
        "All rules with the standard failure threshold (error).",
    ),
    "strict": Profile(
        "strict",
        "All rules; warnings block by default unless fail_on is overridden.",
        fail_on="warning",
    ),
    "security": Profile(
        "security",
        "Secrets, dangerous APIs, disabled transport security, dependency drift, syntax errors, disabled tests and conflict markers.",
        ignore_rules=_ignoring(_SECURITY_RULES),
    ),
    "lightweight": Profile(
        "lightweight",
        "Fast, high-signal checks for large repositories and quick local runs.",
        ignore_rules=_ignoring(_LIGHTWEIGHT_RULES),
    ),
}


def get_profile(name: str) -> Profile:
    """Return the named profile, raising :class:`ProfileError` if unknown."""

    try:
        return PROFILES[name]
    except KeyError as exc:
        allowed = ", ".join(sorted(PROFILES))
        raise ProfileError(f"unknown profile '{name}' (choose from: {allowed})") from exc


def profile_names() -> list[str]:
    return sorted(PROFILES)


def validate_fail_on(value: str, *, allow_never: bool = True) -> str:
    choices = FAIL_ON_CHOICES if allow_never else FAIL_ON_CHOICES[:-1]
    if value not in choices:
        raise ProfileError(
            f"invalid fail_on value '{value}' (choose from: {', '.join(choices)})"
        )
    return value


def effective_ignored_rules(config_ignore: tuple[str, ...], profile_name: str) -> tuple[str, ...]:
    """Combine explicit ignores with the rules disabled by the selected profile."""

    profile = get_profile(profile_name)
    return tuple(sorted(set(config_ignore) | set(profile.ignore_rules)))


def resolve_fail_on(
    explicit: str | None,
    config_value: str | None,
    profile_name: str,
) -> str:
    """Resolve the failure threshold: explicit > config > profile default > error."""

    if explicit is not None:
        return validate_fail_on(explicit)
    if config_value is not None:
        return validate_fail_on(config_value)
    profile = get_profile(profile_name)
    if profile.fail_on is not None:
        return validate_fail_on(profile.fail_on)
    return "error"
