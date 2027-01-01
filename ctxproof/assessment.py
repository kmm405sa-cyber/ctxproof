"""Explainable, deterministic risk assessment layered on top of the v1 score.

The 1.x score (``100 - 15*errors - 5*warnings - 1*infos``) is preserved for
backward compatibility. This module adds a transparent multi-dimension risk
view:

* Every finding family contributes to one of six risk dimensions.
* Each affected dimension is scored by summing severity weights
  (error 40, warning 15, info 4), capped at 100.
* Overall risk is the highest dimension score plus 8 points for each additional
  affected dimension, capped at 100. A single severe family is therefore never
  averaged away, while problems spread across several dimensions raise risk.

The output is deterministic and JSON-serializable; every driver is listed with
its finding counts so a reader can reproduce the number by hand.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .model import Report

METHODOLOGY = "ctxproof-risk-v1"
SEVERITY_RISK: dict[str, int] = {"error": 40, "warning": 15, "info": 4}
BREADTH_PENALTY = 8

DIMENSIONS: tuple[str, ...] = (
    "security",
    "correctness",
    "tests",
    "documentation",
    "hygiene",
    "supply_chain",
)

_CATEGORY_TO_DIMENSION: dict[str, str] = {
    "security": "security",
    "syntax": "correctness",
    "tests": "tests",
    "documentation": "documentation",
    "repository": "documentation",
    "hygiene": "hygiene",
    "risk": "hygiene",
    "dependencies": "supply_chain",
}

DIMENSION_TITLES: dict[str, str] = {
    "security": "Security",
    "correctness": "Correctness",
    "tests": "Tests",
    "documentation": "Documentation",
    "hygiene": "Change hygiene",
    "supply_chain": "Supply chain",
}

RISK_LEVEL_BOUNDS: tuple[tuple[int, str], ...] = ((65, "critical"), (35, "high"), (10, "moderate"))


def risk_level(score: int) -> str:
    """Map a 0-100 risk score to ``low``, ``moderate``, ``high`` or ``critical``."""

    for minimum, name in RISK_LEVEL_BOUNDS:
        if score >= minimum:
            return name
    return "low"


def _dimension_for(category: str) -> str:
    return _CATEGORY_TO_DIMENSION.get(category, "hygiene")


def assess_report(report: "Report") -> dict[str, object]:
    """Return the JSON-serializable risk assessment for ``report``."""

    counts: dict[str, dict[str, int]] = {
        dimension: {"error": 0, "warning": 0, "info": 0} for dimension in DIMENSIONS
    }
    for finding in report.findings:
        dimension = _dimension_for(finding.category)
        counts[dimension][finding.severity] += 1

    dimensions: dict[str, int] = {}
    drivers: list[dict[str, object]] = []
    for dimension in DIMENSIONS:
        breakdown = counts[dimension]
        total = sum(breakdown.values())
        raw = sum(SEVERITY_RISK[severity] * count for severity, count in breakdown.items())
        risk = min(100, raw)
        dimensions[dimension] = risk
        if total:
            drivers.append(
                {
                    "dimension": dimension,
                    "risk": risk,
                    "findings": total,
                    "breakdown": dict(breakdown),
                }
            )
    drivers.sort(key=lambda item: (-int(item["risk"]), str(item["dimension"])))

    affected = [driver for driver in drivers]
    highest = max(dimensions.values()) if dimensions else 0
    breadth = max(0, len(affected) - 1)
    overall = 0 if not drivers else min(100, highest + BREADTH_PENALTY * breadth)
    return {
        "methodology": METHODOLOGY,
        "score": overall,
        "level": risk_level(overall),
        "highest_dimension": highest,
        "affected_dimensions": len(affected),
        "dimensions": dimensions,
        "drivers": drivers,
    }


def describe_assessment(assessment: dict[str, object]) -> str:
    """Return a one-line human explanation of a risk assessment."""

    drivers = assessment.get("drivers") or []
    level = str(assessment.get("level", "low"))
    if not drivers:
        return f"{level} risk (no findings)"
    parts: list[str] = []
    for driver in drivers[:3]:  # type: ignore[index]
        breakdown = driver.get("breakdown", {})  # type: ignore[union-attr]
        bits = [
            f"{breakdown.get(severity, 0)} {severity}"
            + ("s" if breakdown.get(severity, 0) != 1 else "")
            for severity in ("error", "warning", "info")
            if breakdown.get(severity, 0)
        ]
        parts.append(f"{driver['dimension']} ({', '.join(bits)})")  # type: ignore[index]
    suffix = ""
    if len(drivers) > 3:  # type: ignore[arg-type]
        suffix = f", +{len(drivers) - 3} more"  # type: ignore[arg-type]
    return f"{level} risk driven by " + ", ".join(parts) + suffix
