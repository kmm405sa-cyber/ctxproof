"""Deterministic rule registry: maps rule IDs to implementations with per-rule isolation."""

from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from ..catalog import RULES
from ..model import Finding
from ..paths import is_excluded
from ..textsafe import clean_inline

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
    from . import documentation, hygiene, python_ast, risk, rot, security, security_extra, tests

    return [
        ("SP001", security.check_sp001),
        ("SP002", security.check_sp002),
        ("SP003", security.check_sp003),
        ("SEC001", security_extra.check_sec001),
        ("SEC002", security_extra.check_sec002),
        ("DOC001", documentation.check_doc001),
        ("DOC002", documentation.check_doc002),
        ("DOC003", documentation.check_doc003),
        ("DOC004", documentation.check_doc004),
        ("DOC005", documentation.check_doc005),
        ("TST001", tests.check_tst001),
        ("TST002", tests.check_tst002),
        ("TST003", tests.check_tst003),
        ("TST004", tests.check_tst004),
        ("AST001", python_ast.check_ast001),
        ("AST002", python_ast.check_ast002),
        ("AST003", python_ast.check_ast003),
        ("AST004", python_ast.check_ast004),
        ("QLT001", hygiene.check_qlt001),
        ("QLT002", hygiene.check_qlt002),
        ("QLT003", hygiene.check_qlt003),
        ("RSK001", risk.check_rsk001),
        ("DEP001", risk.check_dep001),
        ("DEP002", risk.check_dep002),
        ("REPO001", risk.check_repo001),
        ("ROT001", rot.check_rot001),
        ("ROT002", rot.check_rot002),
        ("ROT003", rot.check_rot003),
        ("ROT004", rot.check_rot004),
    ]


def registered_rule_ids() -> tuple[str, ...]:
    """Return every implemented rule ID in deterministic registry order."""

    return tuple(rule_id for rule_id, _ in _registry())


def run_rules_detailed(ctx: "Context") -> tuple[list[Finding], dict[str, object]]:
    """Run enabled rules with isolation, returning sorted findings and execution status."""

    ignored = set(ctx.config.ignore)
    collected: list[Finding] = []
    executed: list[str] = []
    disabled: list[str] = []
    failed: list[dict[str, str]] = []

    for rule_id, func in _registry():
        if rule_id in ignored:
            disabled.append(rule_id)
            continue
        try:
            hits = func(ctx)
        except Exception as exc:
            failed.append(
                {"rule": rule_id, "error": f"{type(exc).__name__}: {clean_inline(exc)}"}
            )
            ctx.budget.record_event(
                resource="rule_execution",
                scope=rule_id,
                limit=1,
                actual=0,
                detail=f"rule {rule_id} failed cleanly inside isolated boundary ({type(exc).__name__})",
            )
            continue
        executed.append(rule_id)
        collected.extend(hits)

    filtered = [
        finding
        for finding in collected
        if finding.file is None or not is_excluded(finding.file, ctx.config.exclude)
    ]
    unique = list(dict.fromkeys(filtered))
    unique.sort(key=Finding.sort_key)
    meta: dict[str, object] = {
        "rules_executed": executed,
        "rules_disabled": disabled,
        "rules_failed": failed,
    }
    return unique, meta


def run_rules(ctx: "Context") -> list[Finding]:
    """Run every enabled rule, filter ignored/excluded results, sort deterministically."""

    findings, _ = run_rules_detailed(ctx)
    return findings
