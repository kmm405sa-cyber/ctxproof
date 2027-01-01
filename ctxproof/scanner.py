"""Orchestration: collect the change set, run rules and assemble a report."""

from __future__ import annotations

from pathlib import Path

from .config import Config
from .context import Context
from .gitio import collect_changes
from .model import Report
from .rules import run_rules


def scan(
    root: Path,
    config: Config | None = None,
    *,
    staged: bool = False,
    base: str | None = None,
    range_spec: str | None = None,
    fail_on: str = "error",
) -> Report:
    """Run all enabled rules against the requested changes and return a report."""

    resolved_config = config or Config()
    changes = collect_changes(
        root,
        staged=staged,
        base=base,
        range_spec=range_spec,
        excludes=resolved_config.exclude,
    )
    context = Context(root=root, changes=changes, config=resolved_config)
    findings = run_rules(context)
    return Report(
        repository=root.name or "repository",
        mode=changes.mode,
        label=changes.label,
        changes=changes,
        findings=findings,
        fail_on=fail_on,
    )
