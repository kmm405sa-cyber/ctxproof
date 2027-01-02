"""ROT rules: deterministic context rot and stale documentation/instruction checks."""

from __future__ import annotations

from ..context_rot import check_rot_rule
from . import make


def _to_findings(ctx, rule_id: str) -> list:
    return [
        make(issue.rule, issue.message, file=issue.file, line=issue.line)
        for issue in check_rot_rule(ctx, rule_id)
    ]


def check_rot001(ctx) -> list:
    """Detect stale file path references in documentation or agent instructions."""

    return _to_findings(ctx, "ROT001")


def check_rot002(ctx) -> list:
    """Detect stale symbol or signature references in documentation or instructions."""

    return _to_findings(ctx, "ROT002")


def check_rot003(ctx) -> list:
    """Detect version or script reference drift across manifests and context files."""

    return _to_findings(ctx, "ROT003")


def check_rot004(ctx) -> list:
    """Detect contradictory tool or workflow directives across context files."""

    return _to_findings(ctx, "ROT004")
