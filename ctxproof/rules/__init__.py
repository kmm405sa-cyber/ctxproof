"""Deterministic rule registry: maps rule IDs to implementations and runs them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from ..catalog import RULES
from ..model import Finding
from ..paths import is_excluded

if TYPE_CHECKING:
    from ..context import Context

RuleFunc = Callable[["Context"], list[Finding]]


def make(
    rule_id: str,
    message: str,
    *,
    file: str | None = None,
    line: int | None = None,
) -> Finding:
    """Create a finding, validating the rule ID against the catalog."""

    if rule_id not in RULES:
        raise KeyError(f"unknown rule id: {rule_id}")
    return Finding(rule=rule_id, message=message, file=file, line=line)


def _registry() -> list[tuple[str, RuleFunc]]:
    from . import documentation, hygiene, risk, security, tests

    return [
        ("SP001", security.check_sp001),
        ("SP002", security.check_sp002),
        ("SP003", security.check_sp003),
        ("DOC001", documentation.check_doc001),
        ("DOC002", documentation.check_doc002),
        ("DOC003", documentation.check_doc003),
        ("DOC004", documentation.check_doc004),
        ("DOC005", documentation.check_doc005),
        ("TST001", tests.check_tst001),
        ("TST002", tests.check_tst002),
        ("QLT001", hygiene.check_qlt001),
        ("QLT002", hygiene.check_qlt002),
        ("QLT003", hygiene.check_qlt003),
        ("RSK001", risk.check_rsk001),
        ("DEP001", risk.check_dep001),
        ("REPO001", risk.check_repo001),
    ]


def run_rules(ctx: "Context") -> list[Finding]:
    """Run every enabled rule, filter ignored/excluded results, sort deterministically."""

    ignored = set(ctx.config.ignore)
    collected: list[Finding] = []
    for rule_id, func in _registry():
        if rule_id in ignored:
            continue
        collected.extend(func(ctx))

    filtered = [
        finding
        for finding in collected
        if finding.file is None or not is_excluded(finding.file, ctx.config.exclude)
    ]
    unique = list(dict.fromkeys(filtered))
    unique.sort(key=Finding.sort_key)
    return unique
