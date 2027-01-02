"""Trusted operator policy engine: enforces rules, execution, and trust bounds."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from .budgets import DEFAULT_BUDGET
from .catalog import CONFIDENCE_ORDER, RULES, SEVERITY_ORDER
from .paths import is_dependency_manifest, posix
from .signing import load_detached_policy_signature, load_trust_store, verify_policy_signature

if TYPE_CHECKING:
    from .agent import VerificationResult
    from .config import Config
    from .model import Report

POLICY_SCHEMA_VERSION = 1

_FAIL_ON_STRICTNESS: dict[str, int] = {"never": 0, "error": 1, "warning": 2, "info": 3}

_ALLOWED_TOP = frozenset({"schema", "policy"})
_ALLOWED_POLICY_KEYS = frozenset(
    {
        "id",
        "description",
        "extends",
        "fail_on",
        "required_rules",
        "forbidden_suppressions",
        "forbidden_findings",
        "min_confidence",
        "allow_execution",
        "allowed_commands",
        "require_sandbox",
        "require_signature",
        "require_policy_signature",
        "trust_store",
        "require_complete_coverage",
        "require_fresh_evidence",
        "require_structured_tests",
        "min_tests",
        "allowed_paths",
        "forbidden_paths",
        "max_files",
        "max_lines",
        "max_risk_score",
        "required_claims",
        "blocked_packages",
        "allowed_package_sources",
        "block_config_weakening",
    }
)
_MAX_INHERITANCE_DEPTH = 4
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


class PolicyError(Exception):
    """Raised when an operator policy file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class PolicyViolation:
    """Single deterministic policy violation."""

    code: str
    message: str
    detail: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {"code": self.code, "message": self.message, "detail": self.detail}


@dataclass(frozen=True)
class TrustedPolicy:
    """Trusted external policy supplied by an operator or CI pipeline."""

    id: str = "default-trusted-policy"
    description: str = ""
    extends: str | None = None
    fail_on: str | None = None
    required_rules: tuple[str, ...] = ()
    forbidden_suppressions: tuple[str, ...] = ()
    forbidden_findings: tuple[str, ...] = ()
    min_confidence: str | None = None
    allow_execution: bool = False
    allow_execution_locked: bool = False
    allowed_commands: tuple[tuple[str, ...], ...] = ()
    require_sandbox: bool = False
    require_signature: bool = False
    require_policy_signature: bool = False
    trust_store: str | None = None
    require_complete_coverage: bool = False
    require_fresh_evidence: bool = False
    require_structured_tests: bool = False
    min_tests: int | None = None
    allowed_paths: tuple[str, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    max_files: int | None = None
    max_lines: int | None = None
    max_risk_score: int | None = None
    required_claims: tuple[str, ...] = ()
    blocked_packages: tuple[str, ...] = ()
    allowed_package_sources: tuple[str, ...] = ()
    block_config_weakening: bool = True
    sha256: str = ""
    source_path: Path | None = None
    active: bool = False
    signature_verified: bool | None = None

    def policy_digest(self) -> str:
        if self.sha256:
            return self.sha256
        payload = {
            "id": self.id,
            "extends": self.extends,
            "fail_on": self.fail_on,
            "required_rules": list(self.required_rules),
            "forbidden_suppressions": list(self.forbidden_suppressions),
            "forbidden_findings": list(self.forbidden_findings),
            "min_confidence": self.min_confidence,
            "allow_execution": self.allow_execution,
            "allowed_commands": [list(cmd) for cmd in self.allowed_commands],
            "require_sandbox": self.require_sandbox,
            "require_signature": self.require_signature,
            "require_policy_signature": self.require_policy_signature,
            "require_complete_coverage": self.require_complete_coverage,
            "require_fresh_evidence": self.require_fresh_evidence,
            "require_structured_tests": self.require_structured_tests,
            "min_tests": self.min_tests,
            "allowed_paths": list(self.allowed_paths),
            "forbidden_paths": list(self.forbidden_paths),
            "max_files": self.max_files,
            "max_lines": self.max_lines,
            "max_risk_score": self.max_risk_score,
            "required_claims": list(self.required_claims),
            "blocked_packages": list(self.blocked_packages),
            "allowed_package_sources": list(self.allowed_package_sources),
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PolicyEvaluation:
    """Result of evaluating repository inputs, findings, and evidence against policy."""

    passed: bool
    policy_digest: str
    external_policy_applied: bool
    violations: tuple[PolicyViolation, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "policy_digest": self.policy_digest,
            "external_policy_applied": self.external_policy_applied,
            "violations": [v.to_dict() for v in self.violations],
        }


def _str_list(section: dict, key: str, source: str) -> tuple[str, ...]:
    raw = section.get(key, [])
    if not isinstance(raw, list) or any(not isinstance(item, str) or not item.strip() for item in raw):
        raise PolicyError(f"{source}: '{key}' must be a list of non-empty strings")
    return tuple(item.strip() for item in raw)


def _rule_list(section: dict, key: str, source: str) -> tuple[str, ...]:
    items = tuple(item.upper() for item in _str_list(section, key, source))
    unknown = sorted(item for item in items if item not in RULES)
    if unknown:
        raise PolicyError(f"{source}: unknown rule ID(s) in {key}: {', '.join(unknown)}")
    return items


def parse_policy(data: dict, *, source: str = "policy", sha256: str = "", path: Path | None = None) -> TrustedPolicy:
    """Validate and parse a TOML policy document into :class:`TrustedPolicy`."""

    unknown_top = sorted(set(data) - _ALLOWED_TOP)
    if unknown_top:
        raise PolicyError(f"{source}: unknown top-level key(s): {', '.join(unknown_top)}")
    if "schema" in data and data["schema"] != POLICY_SCHEMA_VERSION:
        raise PolicyError(f"{source}: unsupported policy schema {data['schema']!r} (expected 1)")
    section = data.get("policy")
    if not isinstance(section, dict):
        raise PolicyError(f"{source}: missing [policy] table")
    unknown = sorted(set(section) - _ALLOWED_POLICY_KEYS)
    if unknown:
        raise PolicyError(f"{source}: unknown key(s) in [policy]: {', '.join(unknown)}")

    policy_id = str(section.get("id", "trusted-policy")).strip()
    if not policy_id:
        raise PolicyError(f"{source}: [policy].id cannot be empty")
    description = str(section.get("description", "")).strip()

    fail_on = section.get("fail_on")
    if fail_on is not None:
        if not isinstance(fail_on, str) or fail_on not in _FAIL_ON_STRICTNESS:
            raise PolicyError(f"{source}: invalid fail_on {fail_on!r}")

    min_confidence = section.get("min_confidence")
    if min_confidence is not None:
        if not isinstance(min_confidence, str) or min_confidence not in CONFIDENCE_ORDER:
            raise PolicyError(f"{source}: invalid min_confidence {min_confidence!r}")

    required_rules = _rule_list(section, "required_rules", source)
    forbidden_suppressions = _rule_list(section, "forbidden_suppressions", source)
    forbidden_findings = _rule_list(section, "forbidden_findings", source)

    raw_cmds = section.get("allowed_commands", [])
    if not isinstance(raw_cmds, list):
        raise PolicyError(f"{source}: 'allowed_commands' must be a list of command prefix lists")
    allowed_commands: list[tuple[str, ...]] = []
    for idx, cmd in enumerate(raw_cmds, start=1):
        if not isinstance(cmd, list) or not cmd or any(not isinstance(p, str) or not p.strip() for p in cmd):
            raise PolicyError(f"{source}: allowed_commands[{idx}] must be a non-empty list of strings")
        allowed_commands.append(tuple(cmd))

    def _bool(key: str, default: bool) -> bool:
        val = section.get(key, default)
        if not isinstance(val, bool):
            raise PolicyError(f"{source}: '{key}' must be a boolean")
        return val

    def _opt_pos_int(key: str) -> int | None:
        if key not in section:
            return None
        val = section[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise PolicyError(f"{source}: '{key}' must be a positive integer")
        return val

    def _opt_score(key: str) -> int | None:
        if key not in section:
            return None
        val = section[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 100:
            raise PolicyError(f"{source}: '{key}' must be an integer between 0 and 100")
        return val

    extends = section.get("extends")
    if extends is not None and (not isinstance(extends, str) or not extends.strip()):
        raise PolicyError(f"{source}: 'extends' must be a non-empty file path string")

    required_claims = tuple(item.lower() for item in _str_list(section, "required_claims", source))
    if required_claims:
        from .agent import CLAIM_KINDS

        unknown_claims = sorted(c for c in required_claims if c not in CLAIM_KINDS)
        if unknown_claims:
            raise PolicyError(f"{source}: unknown claim kind(s) in required_claims: {', '.join(unknown_claims)}")

    blocked_packages = tuple(item.lower() for item in _str_list(section, "blocked_packages", source))
    allowed_package_sources = _str_list(section, "allowed_package_sources", source)

    trust_store = section.get("trust_store")
    if trust_store is not None and (not isinstance(trust_store, str) or not trust_store.strip()):
        raise PolicyError(f"{source}: 'trust_store' must be a non-empty path string")

    allow_exec_present = "allow_execution" in section
    allow_exec_val = _bool("allow_execution", False)

    return TrustedPolicy(
        id=policy_id,
        description=description,
        extends=extends.strip() if isinstance(extends, str) else None,
        fail_on=fail_on,
        required_rules=required_rules,
        forbidden_suppressions=forbidden_suppressions,
        forbidden_findings=forbidden_findings,
        min_confidence=min_confidence,
        allow_execution=allow_exec_val,
        allow_execution_locked=(allow_exec_present and not allow_exec_val),
        allowed_commands=tuple(allowed_commands),
        require_sandbox=_bool("require_sandbox", False),
        require_signature=_bool("require_signature", False),
        require_policy_signature=_bool("require_policy_signature", False),
        trust_store=trust_store.strip() if isinstance(trust_store, str) else None,
        require_complete_coverage=_bool("require_complete_coverage", False),
        require_fresh_evidence=_bool("require_fresh_evidence", False),
        require_structured_tests=_bool("require_structured_tests", False),
        min_tests=_opt_pos_int("min_tests"),
        allowed_paths=_str_list(section, "allowed_paths", source),
        forbidden_paths=_str_list(section, "forbidden_paths", source),
        max_files=_opt_pos_int("max_files"),
        max_lines=_opt_pos_int("max_lines"),
        max_risk_score=_opt_score("max_risk_score"),
        required_claims=required_claims,
        blocked_packages=blocked_packages,
        allowed_package_sources=allowed_package_sources,
        block_config_weakening=_bool("block_config_weakening", True),
        sha256=sha256,
        source_path=path,
        active=True,
    )


def ensure_policy_outside_repo(policy_path: Path, repo_root: Path | None) -> None:
    """Warn/block accidental trust-escalation when external policy is placed inside untrusted repo."""

    if repo_root is None:
        return
    try:
        real_pol = os.path.realpath(policy_path)
        real_repo = os.path.realpath(repo_root)
        if os.path.commonpath([real_repo, real_pol]) == real_repo:
            # Explicit design check: external trusted policies should live outside
            # the untrusted repository so a PR cannot self-modify policy rules.
            raise PolicyError(
                "external --policy file must live outside the inspected repository root "
                "(repository-local files are untrusted input)"
            )
    except ValueError:
        return


def _merge_policies(
    parent: TrustedPolicy,
    child: TrustedPolicy,
    child_section: dict[str, object],
) -> TrustedPolicy:
    """Inherit rules from ``parent`` while rejecting weakening conflicts in ``child``."""

    if parent.fail_on is not None and "fail_on" in child_section:
        if _FAIL_ON_STRICTNESS[str(child.fail_on)] < _FAIL_ON_STRICTNESS[parent.fail_on]:
            raise PolicyError(
                f"policy inheritance conflict: child fail_on={child.fail_on!r} weakens parent fail_on={parent.fail_on!r}"
            )
    eff_fail_on = child.fail_on
    if eff_fail_on is None or (
        parent.fail_on is not None and _FAIL_ON_STRICTNESS[parent.fail_on] > _FAIL_ON_STRICTNESS[eff_fail_on]
    ):
        eff_fail_on = parent.fail_on

    if parent.min_confidence is not None and "min_confidence" in child_section:
        if CONFIDENCE_ORDER[str(child.min_confidence)] < CONFIDENCE_ORDER[parent.min_confidence]:
            raise PolicyError(
                f"policy inheritance conflict: child min_confidence={child.min_confidence!r} weakens parent {parent.min_confidence!r}"
            )
    eff_conf = child.min_confidence or parent.min_confidence

    for bool_field in (
        "require_sandbox",
        "require_signature",
        "require_policy_signature",
        "require_complete_coverage",
        "require_fresh_evidence",
        "require_structured_tests",
        "block_config_weakening",
    ):
        if getattr(parent, bool_field) and bool_field in child_section and child_section[bool_field] is False:
            raise PolicyError(
                f"policy inheritance conflict: child cannot disable '{bool_field}' inherited from '{parent.id}'"
            )

    if parent.allow_execution_locked and "allow_execution" in child_section and child.allow_execution:
        raise PolicyError(
            f"policy inheritance conflict: child cannot set allow_execution=true when parent '{parent.id}' locks it false"
        )

    for cap_field in ("max_files", "max_lines", "max_risk_score"):
        p_val = getattr(parent, cap_field)
        c_val = getattr(child, cap_field)
        if p_val is not None and c_val is not None and c_val > p_val:
            raise PolicyError(
                f"policy inheritance conflict: child {cap_field}={c_val} exceeds parent {cap_field}={p_val}"
            )

    if parent.min_tests is not None and child.min_tests is not None and child.min_tests < parent.min_tests:
        raise PolicyError(
            f"policy inheritance conflict: child min_tests={child.min_tests} is lower than parent {parent.min_tests}"
        )

    def _cap_min(a: int | None, b: int | None) -> int | None:
        if a is None:
            return b
        return a if b is None else min(a, b)

    def _req_max(a: int | None, b: int | None) -> int | None:
        if a is None:
            return b
        return a if b is None else max(a, b)

    def _narrow(p_list: tuple[str, ...], c_list: tuple[str, ...], field_name: str) -> tuple[str, ...]:
        if not p_list:
            return c_list
        if not c_list:
            return p_list
        extras = [item for item in c_list if item not in p_list]
        if extras:
            raise PolicyError(
                f"policy inheritance conflict: child {field_name} adds entries not permitted by parent ({extras[0]})"
            )
        return c_list

    eff_commands = child.allowed_commands
    if parent.allowed_commands and not child.allowed_commands:
        eff_commands = parent.allowed_commands
    elif parent.allowed_commands and child.allowed_commands:
        parent_set = set(parent.allowed_commands)
        extra_cmds = [cmd for cmd in child.allowed_commands if cmd not in parent_set]
        if extra_cmds:
            raise PolicyError(
                "policy inheritance conflict: child allowed_commands cannot widen parent command allowlist"
            )

    combined_sha = hashlib.sha256(
        f"{parent.policy_digest()}:{child.sha256}".encode("utf-8")
    ).hexdigest()

    return TrustedPolicy(
        id=child.id,
        description=child.description or parent.description,
        extends=child.extends,
        fail_on=eff_fail_on,
        required_rules=tuple(sorted(set(parent.required_rules) | set(child.required_rules))),
        forbidden_suppressions=tuple(
            sorted(set(parent.forbidden_suppressions) | set(child.forbidden_suppressions))
        ),
        forbidden_findings=tuple(
            sorted(set(parent.forbidden_findings) | set(child.forbidden_findings))
        ),
        min_confidence=eff_conf,
        allow_execution=(False if parent.allow_execution_locked else (child.allow_execution or parent.allow_execution)),
        allow_execution_locked=(parent.allow_execution_locked or child.allow_execution_locked),
        allowed_commands=eff_commands,
        require_sandbox=(parent.require_sandbox or child.require_sandbox),
        require_signature=(parent.require_signature or child.require_signature),
        require_policy_signature=(parent.require_policy_signature or child.require_policy_signature),
        trust_store=child.trust_store or parent.trust_store,
        require_complete_coverage=(parent.require_complete_coverage or child.require_complete_coverage),
        require_fresh_evidence=(parent.require_fresh_evidence or child.require_fresh_evidence),
        require_structured_tests=(parent.require_structured_tests or child.require_structured_tests),
        min_tests=_req_max(parent.min_tests, child.min_tests),
        allowed_paths=_narrow(parent.allowed_paths, child.allowed_paths, "allowed_paths"),
        forbidden_paths=tuple(sorted(set(parent.forbidden_paths) | set(child.forbidden_paths))),
        max_files=_cap_min(parent.max_files, child.max_files),
        max_lines=_cap_min(parent.max_lines, child.max_lines),
        max_risk_score=_cap_min(parent.max_risk_score, child.max_risk_score),
        required_claims=tuple(sorted(set(parent.required_claims) | set(child.required_claims))),
        blocked_packages=tuple(sorted(set(parent.blocked_packages) | set(child.blocked_packages))),
        allowed_package_sources=_narrow(
            parent.allowed_package_sources, child.allowed_package_sources, "allowed_package_sources"
        ),
        block_config_weakening=(parent.block_config_weakening or child.block_config_weakening),
        sha256=combined_sha,
        source_path=child.source_path,
        active=True,
    )


def load_policy(
    path: Path,
    *,
    repo_root: Path | None = None,
    allow_in_repo: bool = False,
    require_signature: bool = False,
    trust_store: dict[str, object] | None = None,
    public_key_pem: bytes | None = None,
    _seen: set[str] | None = None,
    _depth: int = 0,
) -> TrustedPolicy:
    """Read, validate, inherit (``extends``), and optionally verify signature of a TOML policy."""

    if _depth > _MAX_INHERITANCE_DEPTH:
        raise PolicyError(f"policy inheritance depth exceeded limit ({_MAX_INHERITANCE_DEPTH})")
    if not path.is_file():
        raise PolicyError(f"policy file not found: {path}")
    real = os.path.realpath(path)
    seen = set(_seen or ())
    if real in seen:
        raise PolicyError(f"cyclic policy inheritance detected at {path}")
    seen.add(real)
    if not allow_in_repo:
        ensure_policy_outside_repo(path, repo_root)
    try:
        if path.stat().st_size > DEFAULT_BUDGET.max_config_bytes:
            raise PolicyError(f"policy file exceeds {DEFAULT_BUDGET.max_config_bytes} byte limit")
        raw = path.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except PolicyError:
        raise
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    digest = hashlib.sha256(raw).hexdigest()
    child = parse_policy(data, source=str(path), sha256=digest, path=path)
    child_section = data.get("policy") or {}

    if child.extends:
        parent_candidate = Path(child.extends)
        if not parent_candidate.is_absolute():
            parent_candidate = (path.parent / parent_candidate).resolve()
        parent = load_policy(
            parent_candidate,
            repo_root=repo_root,
            allow_in_repo=allow_in_repo,
            require_signature=require_signature,
            trust_store=trust_store,
            public_key_pem=public_key_pem,
            _seen=seen,
            _depth=_depth + 1,
        )
        merged = _merge_policies(parent, child, child_section)  # type: ignore[arg-type]
    else:
        merged = child

    sig_verified: bool | None = None
    if require_signature or merged.require_policy_signature:
        resolved_ts = trust_store
        if resolved_ts is None and merged.trust_store:
            ts_path = Path(merged.trust_store)
            if not ts_path.is_absolute() and path.parent:
                ts_path = (path.parent / ts_path).resolve()
            resolved_ts = load_trust_store(ts_path)
        sig_env = load_detached_policy_signature(path)
        sig_status = verify_policy_signature(
            raw,
            sig_env,
            trust_store=resolved_ts,
            public_key_pem=public_key_pem,
        )
        if sig_status.get("authenticity") != "valid_trusted":
            reasons = "; ".join(str(r) for r in sig_status.get("reasons", []))
            raise PolicyError(
                f"trusted Ed25519 policy signature required for {path} (status={sig_status.get('authenticity')}: {reasons})"
            )
        sig_verified = True

    return replace(merged, signature_verified=sig_verified)


def enforce_config_ceiling(config: "Config", policy: TrustedPolicy) -> tuple["Config", list[PolicyViolation]]:
    """Enforce trusted policy floors/ceilings over repo config, recording weakening attempts."""

    if not policy.active:
        return config, []

    violations: list[PolicyViolation] = []
    updated = config

    # Required rules cannot be ignored by repo config.
    ignored_set = set(config.ignore)
    blocked_ignores = sorted(rule for rule in policy.required_rules if rule in ignored_set)
    if blocked_ignores:
        if policy.block_config_weakening:
            violations.append(
                PolicyViolation(
                    code="POL_IGNORED_REQUIRED_RULE",
                    message=f"repository config attempts to ignore policy-required rule(s): {', '.join(blocked_ignores)}",
                    detail={"rules": blocked_ignores},
                )
            )
        updated = replace(
            updated,
            ignore=tuple(rule for rule in config.ignore if rule not in policy.required_rules),
        )

    # Cap max_files / max_lines tightly when policy sets stricter budgets.
    if policy.max_files is not None and config.max_files > policy.max_files:
        if policy.block_config_weakening:
            violations.append(
                PolicyViolation(
                    code="POL_WEAKENED_MAX_FILES",
                    message=f"repository max_files={config.max_files} weakens policy max_files={policy.max_files}",
                    detail={"repo": config.max_files, "policy": policy.max_files},
                )
            )
        updated = replace(updated, max_files=policy.max_files)

    if policy.max_lines is not None and config.max_lines > policy.max_lines:
        if policy.block_config_weakening:
            violations.append(
                PolicyViolation(
                    code="POL_WEAKENED_MAX_LINES",
                    message=f"repository max_lines={config.max_lines} weakens policy max_lines={policy.max_lines}",
                    detail={"repo": config.max_lines, "policy": policy.max_lines},
                )
            )
        updated = replace(updated, max_lines=policy.max_lines)

    # Effective fail_on cannot be more permissive than policy.fail_on.
    if policy.fail_on is not None and config.fail_on is not None:
        if _FAIL_ON_STRICTNESS[config.fail_on] < _FAIL_ON_STRICTNESS[policy.fail_on]:
            if policy.block_config_weakening:
                violations.append(
                    PolicyViolation(
                        code="POL_WEAKENED_FAIL_ON",
                        message=f"repository fail_on={config.fail_on!r} weakens policy fail_on={policy.fail_on!r}",
                        detail={"repo": config.fail_on, "policy": policy.fail_on},
                    )
                )
            updated = replace(updated, fail_on=policy.fail_on)

    # Forbidden suppressions are removed cleanly when policy blocks them.
    if policy.forbidden_suppressions and config.suppressions:
        blocked = [s for s in config.suppressions if s.rule in policy.forbidden_suppressions]
        if blocked:
            violations.append(
                PolicyViolation(
                    code="POL_FORBIDDEN_SUPPRESSION",
                    message=(
                        "repository config attempts to suppress policy-protected rule(s): "
                        + ", ".join(sorted({s.rule for s in blocked}))
                    ),
                    detail={"rules": sorted({s.rule for s in blocked})},
                )
            )
            updated = replace(
                updated,
                suppressions=tuple(
                    s for s in config.suppressions if s.rule not in policy.forbidden_suppressions
                ),
            )

    return updated, violations


def evaluate_policy(
    policy: TrustedPolicy,
    *,
    config_violations: list[PolicyViolation] | tuple[PolicyViolation, ...] = (),
    report: "Report | None" = None,
    verification: "VerificationResult | None" = None,
    evidence_status: dict[str, object] | None = None,
    coverage_complete: bool | None = None,
) -> PolicyEvaluation:
    """Evaluate scan findings, changed paths, contract checks, coverage, and signatures."""

    digest = policy.policy_digest()
    if not policy.active:
        return PolicyEvaluation(
            passed=True,
            policy_digest=digest,
            external_policy_applied=False,
            violations=(),
        )

    violations: list[PolicyViolation] = list(config_violations)

    if report is not None:
        enabled = set(report.analysis.get("rules_enabled") or [])  # type: ignore[arg-type]
        missing_rules = sorted(rule for rule in policy.required_rules if rule not in enabled)
        if missing_rules:
            violations.append(
                PolicyViolation(
                    code="POL_MISSING_REQUIRED_RULE",
                    message=f"policy-required rule(s) not enabled by active profile/config: {', '.join(missing_rules)}",
                    detail={"rules": missing_rules},
                )
            )

        # Forbidden suppressions in active report (including baseline).
        for item in report.suppressed:
            if item.finding.rule in policy.forbidden_suppressions:
                violations.append(
                    PolicyViolation(
                        code="POL_FORBIDDEN_SUPPRESSION_ACTIVE",
                        message=f"suppressed finding violates policy rule {item.finding.rule}",
                        detail={"rule": item.finding.rule, "source": item.source},
                    )
                )

        # Forbidden active findings matching rule or confidence bounds.
        for finding in report.findings:
            if finding.rule in policy.forbidden_findings:
                violations.append(
                    PolicyViolation(
                        code="POL_FORBIDDEN_FINDING",
                        message=f"forbidden rule {finding.rule} triggered in {finding.file or 'repository'}",
                        detail={"rule": finding.rule, "file": finding.file, "line": finding.line},
                    )
                )
            if (
                policy.fail_on is not None
                and policy.fail_on != "never"
                and SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[policy.fail_on]
            ):
                if policy.min_confidence is None or (
                    CONFIDENCE_ORDER[finding.confidence] >= CONFIDENCE_ORDER[policy.min_confidence]
                ):
                    violations.append(
                        PolicyViolation(
                            code="POL_THRESHOLD_FINDING",
                            message=f"finding {finding.rule} ({finding.severity}/{finding.confidence}) meets policy threshold {policy.fail_on}",
                            detail={"rule": finding.rule, "severity": finding.severity},
                        )
                    )

        # Path scope enforcement.
        changed = sorted(report.changes.paths())
        for path in changed:
            norm = posix(path)
            if policy.forbidden_paths and any(fnmatch.fnmatch(norm, pat) for pat in policy.forbidden_paths):
                violations.append(
                    PolicyViolation(
                        code="POL_FORBIDDEN_PATH",
                        message=f"changed path '{norm}' matches policy forbidden_paths",
                        detail={"path": norm},
                    )
                )
            if policy.allowed_paths and not any(fnmatch.fnmatch(norm, pat) for pat in policy.allowed_paths):
                violations.append(
                    PolicyViolation(
                        code="POL_OUT_OF_SCOPE_PATH",
                        message=f"changed path '{norm}' is outside policy allowed_paths",
                        detail={"path": norm},
                    )
                )

        if policy.max_risk_score is not None:
            risk_score = int(report.assessment().get("score", 0))
            if risk_score > policy.max_risk_score:
                violations.append(
                    PolicyViolation(
                        code="POL_RISK_SCORE_EXCEEDED",
                        message=f"change risk score {risk_score}/100 exceeds policy max_risk_score={policy.max_risk_score}",
                        detail={"risk_score": risk_score, "max_risk_score": policy.max_risk_score},
                    )
                )

        if policy.blocked_packages or policy.allowed_package_sources:
            for change in report.changes.files:
                if change.is_deleted or not is_dependency_manifest(change.path):
                    continue
                for line in change.added:
                    txt = line.text
                    low = txt.lower()
                    for pkg in policy.blocked_packages:
                        if re.search(rf"(?<![\w.-]){re.escape(pkg)}(?![\w.-])", low):
                            violations.append(
                                PolicyViolation(
                                    code="POL_BLOCKED_PACKAGE",
                                    message=f"blocked package '{pkg}' added in '{change.path}:{line.number}'",
                                    detail={"package": pkg, "file": change.path, "line": line.number},
                                )
                            )
                    if policy.allowed_package_sources:
                        for match in _URL_RE.finditer(txt):
                            url = match.group(0)
                            if not any(url.startswith(prefix) for prefix in policy.allowed_package_sources):
                                violations.append(
                                    PolicyViolation(
                                        code="POL_DISALLOWED_PACKAGE_SOURCE",
                                        message=f"package URL '{url}' in '{change.path}:{line.number}' violates allowed_package_sources",
                                        detail={"url": url, "file": change.path, "line": line.number},
                                    )
                                )

        if coverage_complete is None:
            cov = report.analysis.get("coverage")
            if isinstance(cov, dict) and "coverage_complete" in cov:
                coverage_complete = bool(cov["coverage_complete"])

    if verification is not None and policy.required_claims:
        verified_kinds = {c.kind for c in verification.claims if c.status == "verified"}
        for req_kind in policy.required_claims:
            if req_kind not in verified_kinds:
                violations.append(
                    PolicyViolation(
                        code="POL_MISSING_REQUIRED_CLAIM",
                        message=f"policy requires a verified '{req_kind}' claim in the contract verification result",
                        detail={"claim_kind": req_kind},
                    )
                )

    if policy.require_complete_coverage and coverage_complete is False:
        violations.append(
            PolicyViolation(
                code="POL_INCOMPLETE_COVERAGE",
                message="resource limits prevented complete coverage while policy requires completeness",
                detail={},
            )
        )

    if verification is not None and policy.require_structured_tests:
        test_claims = [c for c in verification.claims if c.kind == "test_passes"]
        if not test_claims:
            violations.append(
                PolicyViolation(
                    code="POL_MISSING_TEST_EVIDENCE",
                    message="policy requires structured test execution evidence, but no test_passes claim is present",
                    detail={},
                )
            )
        for claim in test_claims:
            ev = claim.evidence
            source = ev.get("report_source")
            executed = ev.get("tests_executed")
            if source == "exit_code_only" or not ev.get("executed"):
                violations.append(
                    PolicyViolation(
                        code="POL_UNSTRUCTURED_TESTS",
                        message=f"claim {claim.id} lacks executed structured test evidence",
                        detail={"claim": claim.id, "report_source": source},
                    )
                )
            if policy.min_tests is not None and (not isinstance(executed, int) or executed < policy.min_tests):
                violations.append(
                    PolicyViolation(
                        code="POL_MIN_TESTS_NOT_MET",
                        message=f"claim {claim.id} executed {executed!r} tests (< policy min_tests={policy.min_tests})",
                        detail={"claim": claim.id, "executed": executed, "min_tests": policy.min_tests},
                    )
                )

    if evidence_status is not None:
        if policy.require_fresh_evidence and evidence_status.get("status") != "valid":
            violations.append(
                PolicyViolation(
                    code="POL_EVIDENCE_NOT_CURRENT",
                    message=f"evidence status is {evidence_status.get('status')!r}, required 'valid'",
                    detail={"status": evidence_status.get("status")},
                )
            )
        if policy.require_signature and evidence_status.get("authenticity") != "valid_trusted":
            violations.append(
                PolicyViolation(
                    code="POL_UNTRUSTED_SIGNATURE",
                    message=f"policy requires valid_trusted Ed25519 signature (got {evidence_status.get('authenticity')!r})",
                    detail={"authenticity": evidence_status.get("authenticity")},
                )
            )

    return PolicyEvaluation(
        passed=not violations,
        policy_digest=digest,
        external_policy_applied=True,
        violations=tuple(violations),
    )
