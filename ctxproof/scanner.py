"""Orchestration: collect the change set, run rules and assemble a report."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from . import lang_parsers
from .analyzers import analyzer_capabilities
from .budgets import BudgetTracker, DEFAULT_BUDGET, ResourceBudget
from .cache import VerificationCache, default_cache_dir
from .config import Config, config_digest
from .context import Context
from .gitio import collect_changes, inspect_git_state
from .languages import (
    LEVEL_AST,
    LEVEL_DOCUMENTATION,
    analyze_changes,
    support_for,
)
from .model import ChangeSet, Finding, Report
from .paths import detect_path_collisions, posix, suffix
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


def _summarize_analyzer_capabilities(changes: ChangeSet) -> dict[str, object]:
    """Summarize registered parser capabilities alongside changed-file coverage."""

    caps = analyzer_capabilities()
    parsers = caps.get("parsers") if isinstance(caps.get("parsers"), list) else []
    ast_langs = sorted(
        str(item["language"])
        for item in parsers
        if isinstance(item, dict) and item.get("capability_level") == "ast-aware"
    )
    syntax_langs = sorted(
        str(item["language"])
        for item in parsers
        if isinstance(item, dict) and item.get("capability_level") == "syntax-aware"
    )

    changed_files: list[dict[str, object]] = []
    level_counts: dict[str, int] = {}
    for change in sorted(changes.files, key=lambda item: posix(item.path)):
        if change.is_deleted:
            continue
        rel = posix(change.path)
        detected = lang_parsers.detect_language(rel)
        support = support_for(rel)
        if (support is not None and support.level == LEVEL_AST) or detected == "python":
            level = "ast-aware"
            backend = "python-stdlib-ast"
        elif detected != "unknown":
            level = "syntax-aware"
            backend = "ctxproof-lexer-v1"
        elif support is not None and support.level == LEVEL_DOCUMENTATION:
            level = "documentation-links"
            backend = "documentation-links"
        elif support is not None:
            level = support.level
            backend = "line-pattern"
        else:
            level = "unsupported"
            backend = "none"
        level_counts[level] = level_counts.get(level, 0) + 1
        changed_files.append(
            {
                "path": rel,
                "detected_language": detected,
                "registered_language": support.language if support is not None else None,
                "registered_level": support.level if support is not None else None,
                "capability_level": level,
                "parser_backend": backend,
            }
        )

    return {
        "tree_sitter_available": bool(caps.get("tree_sitter_available", False)),
        "supported_parsers": len(parsers),
        "parser_levels": {
            "ast-aware": ast_langs,
            "syntax-aware": syntax_langs,
        },
        "changed_files": changed_files,
        "changed_by_level": dict(sorted(level_counts.items())),
    }


def _build_verification_limitations(
    *,
    unregistered_files: int,
    coverage_complete: bool,
    limit_events_count: int,
    capabilities: dict[str, object],
    rules_disabled: list[str],
    rules_failed: list[dict[str, str]],
    expired_suppressions: int,
) -> list[str]:
    """Return explicit deterministic statements about scan scope and limitations."""

    limitations: list[str] = []
    if unregistered_files > 0:
        limitations.append(
            f"{unregistered_files} changed file(s) have unregistered extensions and received generic diff checks only (no language parser)."
        )
    if not coverage_complete:
        limitations.append(
            f"Coverage incomplete: {limit_events_count} resource budget limit event(s) reached; some files or AST checks were skipped."
        )
    if rules_failed:
        limitations.append(
            f"{len(rules_failed)} rule(s) failed inside isolated execution boundaries and could not complete."
        )
    if rules_disabled:
        limitations.append(
            f"{len(rules_disabled)} rule(s) were disabled by profile or repository configuration."
        )
    if expired_suppressions > 0:
        limitations.append(
            f"{expired_suppressions} configured suppression(s) expired and did not suppress matching findings."
        )

    by_level = capabilities.get("changed_by_level")
    non_python_count = 0
    if isinstance(by_level, dict):
        non_python_count = int(by_level.get("syntax-aware", 0)) + int(
            by_level.get("line-pattern", 0)
        )
    if non_python_count > 0:
        limitations.append(
            f"Non-Python changed files ({non_python_count}) use syntax-aware lexical tokenizers or line patterns without external compilation or typechecking."
        )
    else:
        limitations.append(
            "Non-Python analysis scope uses syntax-aware lexical tokenizers or line patterns without external compilation or typechecking."
        )

    limitations.append(
        "Passive static checks only: scan does not execute repository code, run test suites, invoke external typecheckers, or query remote vulnerability databases."
    )
    return limitations


def _evidence_source_for_finding(finding: Finding, context: Context) -> str:
    """Identify the deterministic analyzer mechanism that produced ``finding``."""

    rule = finding.rule
    path = finding.file or ""
    ext = suffix(path) if path else ""
    if rule in {"AST001", "AST002", "AST004"}:
        return "python-stdlib-ast"
    if rule in {"AST003", "TST004"}:
        if ext in {".py", ".pyi"}:
            return "python-stdlib-ast"
        if path and lang_parsers.detect_language(path) != "unknown":
            return "syntax-aware-lexer"
        return "line-pattern"
    if rule in {"SEC001", "SEC002"}:
        if ext in {".py", ".pyi"}:
            cached_py = context._py_analysis_cache.get(path)
            if isinstance(cached_py, dict) and cached_py.get("ok"):
                return "python-stdlib-ast"
        if path and lang_parsers.detect_language(path) != "unknown":
            return "syntax-aware-comment-stripped-pattern"
        return "diff-added-lines"
    if rule in {"SP001", "SP003", "QLT001", "QLT002", "QLT003", "TST003", "DEP002"}:
        return "diff-added-lines"
    if rule in {"SP002", "TST002", "DOC003", "DEP001"}:
        return "changeset-paths"
    if rule == "TST001":
        return "test-naming-convention"
    if rule in {"DOC001", "DOC005"}:
        return "markdown-link-resolution"
    if rule == "DOC002":
        return "line-pattern-symbol-diff"
    if rule == "DOC004":
        return "diff-cli-flag-scan"
    if rule == "RSK001":
        return "changeset-metrics"
    if rule == "REPO001":
        return "repository-tree"
    return "deterministic-rule"


def _build_finding_explanations(
    findings: list[Finding],
    context: Context,
) -> list[dict[str, object]]:
    """Return deterministic explainability metadata for every active finding."""

    return [
        {
            "rule": finding.rule,
            "fingerprint": finding.fingerprint,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "category": finding.category,
            "evidence_source": _evidence_source_for_finding(finding, context),
            "remediation": finding.fix,
            "file": finding.file,
            "line": finding.line,
        }
        for finding in findings
    ]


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
    expired_suppressions = expired_suppression_count(resolved_config, today)
    analysis["expired_suppressions"] = expired_suppressions
    analysis["coverage"] = tracker.to_dict()
    analysis["git_state"] = inspect_git_state(root, include_submodules=include_submodules)
    analysis["path_collisions"] = detect_path_collisions(list(changes.paths()))
    analysis["sensitive_paths"] = _detect_sensitive_paths(changes.paths())
    analysis["cache"] = cache.stats()

    capabilities = _summarize_analyzer_capabilities(changes)
    unregistered_files = int(analysis.get("unregistered_files", 0))
    analysis["analyzer_capabilities"] = capabilities
    analysis["verification_limitations"] = _build_verification_limitations(
        unregistered_files=unregistered_files,
        coverage_complete=tracker.coverage_complete,
        limit_events_count=len(tracker.events),
        capabilities=capabilities,
        rules_disabled=list(rule_meta["rules_disabled"]),  # type: ignore[arg-type]
        rules_failed=list(rule_meta["rules_failed"]),  # type: ignore[arg-type]
        expired_suppressions=expired_suppressions,
    )
    analysis["finding_explanations"] = _build_finding_explanations(active, context)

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
