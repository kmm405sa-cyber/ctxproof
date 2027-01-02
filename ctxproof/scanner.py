"""Orchestration: collect the change set, run rules and assemble a report."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from .budgets import BudgetTracker, DEFAULT_BUDGET, ResourceBudget
from .cache import VerificationCache, default_cache_dir
from .config import Config, config_digest
from .context import Context
from .gitio import collect_changes, inspect_git_state
from .languages import analyze_changes
from .model import Report
from .paths import detect_path_collisions, posix
from .policy import TrustedPolicy, enforce_config_ceiling, evaluate_policy
from .profiles import effective_ignored_rules, resolve_fail_on
from .rules import registered_rule_ids, run_rules_detailed
from .suppressions import (
    apply_suppressions,
    expired_suppression_count,
    normalize_baseline_path,
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:auth|login|oauth|oidc|jwt|session|rbac|acl|permission|security|crypto|signing|"
    r"policy|admin|middleware/auth|\.github/workflows|requirements[^/]*\.txt|pyproject\.toml|"
    r"package(?:-lock)?\.json|cargo\.toml|go\.(?:mod|sum)|poetry\.lock|uv\.lock)(?:/|$|\.)"
)


def _detect_sensitive_paths(paths: set[str]) -> list[str]:
    return sorted(posix(p) for p in paths if _SENSITIVE_PATH_RE.search(posix(p)))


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
    policy: TrustedPolicy | None = None,
    budget: ResourceBudget | None = None,
    include_submodules: bool = False,
    use_cache: bool = True,
    cache_dir: Path | None = None,
) -> Report:
    """Run enabled rules against the requested changes and return a report."""

    tracker = BudgetTracker(budget or DEFAULT_BUDGET)
    base_config = config or Config()
    resolved_config, config_violations = (
        enforce_config_ceiling(base_config, policy)
        if (policy is not None and policy.active)
        else (base_config, [])
    )

    excludes = [*resolved_config.exclude, *extra_excludes]
    effective_baseline = baseline if baseline is not None else resolved_config.baseline
    if use_suppressions and effective_baseline is not None:
        excludes.append(normalize_baseline_path(effective_baseline))

    changes = collect_changes(
        root,
        staged=staged,
        base=base,
        range_spec=range_spec,
        excludes=tuple(excludes),
        budget=tracker,
    )
    ignored = effective_ignored_rules(resolved_config.ignore, resolved_config.profile)
    if policy is not None and policy.active and policy.required_rules:
        ignored = tuple(r for r in ignored if r not in policy.required_rules)
    run_config = replace(resolved_config, ignore=ignored)

    resolved_cache_dir = (
        cache_dir if cache_dir is not None else (default_cache_dir(root) if use_cache else None)
    )
    cache = VerificationCache(
        resolved_cache_dir,
        enabled=bool(use_cache and resolved_cache_dir is not None),
        config_digest=config_digest(run_config),
        policy_digest=policy.policy_digest() if (policy is not None and policy.active) else "",
    )

    context = Context(root=root, changes=changes, config=run_config, budget=tracker, cache=cache)
    findings, rule_meta = run_rules_detailed(context)
    cache.save()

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
    analysis["rules_disabled"] = rule_meta["rules_disabled"]
    analysis["rules_failed"] = rule_meta["rules_failed"]
    analysis["expired_suppressions"] = expired_suppression_count(resolved_config, today)
    analysis["coverage"] = tracker.to_dict()
    analysis["git_state"] = inspect_git_state(root, include_submodules=include_submodules)
    analysis["path_collisions"] = detect_path_collisions(list(changes.paths()))
    analysis["sensitive_paths"] = _detect_sensitive_paths(changes.paths())
    analysis["cache"] = cache.stats()

    resolved_fail_on = resolve_fail_on(fail_on, resolved_config.fail_on, resolved_config.profile)
    if policy is not None and policy.active and policy.fail_on is not None:
        from .policy import _FAIL_ON_STRICTNESS

        if _FAIL_ON_STRICTNESS[policy.fail_on] > _FAIL_ON_STRICTNESS[resolved_fail_on]:
            resolved_fail_on = policy.fail_on

    report = Report(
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
    if policy is not None and policy.active:
        pol_eval = evaluate_policy(
            policy,
            config_violations=config_violations,
            report=report,
            coverage_complete=tracker.coverage_complete,
        )
        analysis["policy"] = pol_eval.to_dict()
    return report
