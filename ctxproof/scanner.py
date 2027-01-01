"""Orchestration: collect the change set, run rules and assemble a report."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .config import Config
from .context import Context
from .gitio import collect_changes
from .languages import analyze_changes
from .model import Report
from .profiles import effective_ignored_rules, resolve_fail_on
from .rules import registered_rule_ids, run_rules
from .suppressions import (
    apply_suppressions,
    expired_suppression_count,
    normalize_baseline_path,
)


def scan(
    root: Path,
    config: Config | None = None,
    *,
    staged: bool = False,
    base: str | None = None,
    range_spec: str | None = None,
    fail_on: str | None = None,
    baseline: str | None = None,
    use_suppressions: bool = True,
    today=None,
    extra_excludes: tuple[str, ...] = (),
) -> Report:
    """Run enabled rules against the requested changes and return a report.

    ``fail_on`` is the explicit CLI override; when omitted the config value,
    then the profile default, then ``error`` is used. ``baseline`` overrides a
    baseline configured in ``.ctxproof.toml``.
    """

    resolved_config = config or Config()
    excludes = [*resolved_config.exclude, *extra_excludes]
    effective_baseline = baseline if baseline is not None else resolved_config.baseline
    if use_suppressions and effective_baseline is not None:
        # A baseline file is a tool artifact, not part of the change under review.
        excludes.append(normalize_baseline_path(effective_baseline))
    changes = collect_changes(
        root,
        staged=staged,
        base=base,
        range_spec=range_spec,
        excludes=tuple(excludes),
    )
    ignored = effective_ignored_rules(resolved_config.ignore, resolved_config.profile)
    run_config = replace(resolved_config, ignore=ignored)
    context = Context(root=root, changes=changes, config=run_config)
    findings = run_rules(context)
    if use_suppressions:
        active, suppressed = apply_suppressions(
            findings,
            resolved_config,
            root,
            baseline_path=baseline,
            today=today,
        )
    else:
        active, suppressed = findings, []

    analysis = analyze_changes(changes)
    ignored_set = set(ignored)
    analysis["rules_enabled"] = [
        rule_id for rule_id in registered_rule_ids() if rule_id not in ignored_set
    ]
    analysis["expired_suppressions"] = expired_suppression_count(resolved_config, today)

    resolved_fail_on = resolve_fail_on(fail_on, resolved_config.fail_on, resolved_config.profile)
    return Report(
        repository=root.name or "repository",
        mode=changes.mode,
        label=changes.label,
        changes=changes,
        findings=active,
        fail_on=resolved_fail_on,
        profile=resolved_config.profile,
        suppressed=suppressed,
        analysis=analysis,
    )
