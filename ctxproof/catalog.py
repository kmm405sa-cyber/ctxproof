"""Rule catalog: the single source of truth for rule IDs, severities and fixes."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER: dict[str, int] = {"info": 1, "warning": 2, "error": 3}
SEVERITY_LABEL: dict[str, str] = {"info": "INFO", "warning": "WARN", "error": "ERROR"}
SEVERITY_WEIGHT: dict[str, int] = {"error": 15, "warning": 5, "info": 1}

CONFIDENCE_LEVELS: tuple[str, ...] = ("low", "medium", "high")
CONFIDENCE_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

CATEGORY_TITLES: dict[str, str] = {
    "security": "Security & secrets",
    "documentation": "Documentation & context",
    "rot": "Context rot & stale state",
    "tests": "Tests",
    "hygiene": "Code hygiene",
    "syntax": "Python AST",
    "risk": "Change risk",
    "dependencies": "Dependencies",
    "repository": "Repository",
}

_PREFIX_TO_CATEGORY: tuple[tuple[str, str], ...] = (
    ("REPO", "repository"),
    ("DOC", "documentation"),
    ("ROT", "rot"),
    ("TST", "tests"),
    ("QLT", "hygiene"),
    ("AST", "syntax"),
    ("RSK", "risk"),
    ("DEP", "dependencies"),
    ("SEC", "security"),
    ("SP", "security"),
)


@dataclass(frozen=True)
class RuleDef:
    """Definition of a single deterministic rule."""

    id: str
    title: str
    severity: str
    summary: str
    fix: str
    confidence: str = "medium"
    tier: str = "core"

    @property
    def category(self) -> str:
        """Return the rule family key derived from the rule ID prefix."""

        for prefix, category in _PREFIX_TO_CATEGORY:
            if self.id.startswith(prefix):
                return category
        raise ValueError(f"unknown rule prefix: {self.id}")

    @property
    def category_title(self) -> str:
        """Return the human-readable family name."""

        return CATEGORY_TITLES[self.category]


_DEFS: tuple[RuleDef, ...] = (
    RuleDef(
        "SP001",
        "Hardcoded secret in added line",
        "error",
        "Detects credential formats and secret-like assignments in added lines without echoing the value.",
        "Remove the credential from the change and load it from the environment or a secret manager.",
        confidence="high",
    ),
    RuleDef(
        "SP002",
        "Sensitive file changed",
        "error",
        "Flags changes to files that usually hold credentials (.env, private keys, credential stores).",
        "Remove the sensitive file from the change and keep secrets outside the repository.",
        confidence="high",
    ),
    RuleDef(
        "SP003",
        "High-entropy secret-like value",
        "warning",
        "Warns when a long, high-entropy literal is assigned to a secret-like name.",
        "Confirm the value is not a credential; if it is, load it from the environment.",
        confidence="medium",
    ),
    RuleDef(
        "SEC001",
        "Dangerous dynamic execution or unsafe deserialization added",
        "error",
        "Detects added code that evaluates dynamic input or deserializes untrusted data with inherently unsafe APIs.",
        "Replace dynamic evaluation with explicit parsing and use safe deserialization formats (for example JSON or yaml.safe_load).",
        confidence="high",
    ),
    RuleDef(
        "SEC002",
        "TLS certificate verification disabled",
        "error",
        "Detects added code or configuration that disables TLS certificate verification.",
        "Keep certificate verification enabled and configure a trusted CA bundle instead.",
        confidence="high",
    ),
    RuleDef(
        "DOC001",
        "Broken relative Markdown link",
        "error",
        "Checks that relative links and images in changed Markdown files resolve to existing repository paths.",
        "Fix the link target or add the missing file.",
        confidence="high",
    ),
    RuleDef(
        "DOC002",
        "Docs reference removed symbol",
        "warning",
        "Flags documentation that still mentions a symbol removed by the change.",
        "Update the documentation to match the new public interface.",
        confidence="medium",
    ),
    RuleDef(
        "DOC003",
        "Code changed without documentation update",
        "info",
        "Reminds authors to update docs when source files change.",
        "Update the README or docs when behavior or interfaces change.",
        confidence="low",
    ),
    RuleDef(
        "DOC004",
        "Removed CLI flag still in docs",
        "warning",
        "Flags a removed command-line flag that documentation still advertises.",
        "Remove or update the documented flag.",
        confidence="medium",
    ),
    RuleDef(
        "DOC005",
        "Deleted file still linked from docs",
        "warning",
        "Finds Markdown links that still point at a file deleted or moved by the change.",
        "Update or remove the link to the removed path.",
        confidence="high",
    ),
    RuleDef(
        "TST001",
        "Source changed without matching test",
        "warning",
        "Warns when a changed source module has no corresponding test file in the repository.",
        "Add a test file that follows the naming convention for this language.",
        confidence="medium",
    ),
    RuleDef(
        "TST002",
        "Test file deleted",
        "warning",
        "Flags deleted test files (or test files renamed to non-test paths) so dropped coverage is deliberate.",
        "Replace the deleted coverage or document why the tests are no longer needed.",
        confidence="high",
    ),
    RuleDef(
        "TST003",
        "Test skipped or disabled",
        "warning",
        "Detects added skip markers that silently disable tests (decorators, skip calls, or skip attributes).",
        "Remove the skip or link the test to a tracked issue with an explicit reason.",
        confidence="high",
    ),
    RuleDef(
        "TST004",
        "Tautological or vacuous test assertion",
        "warning",
        "Detects constant tautological assertions (e.g. assert True, assert x == x, expect(true).toBe(true)) or empty pass-only test functions.",
        "Replace vacuous assertions with behavioral assertions checking real outputs or exceptions.",
        confidence="high",
    ),
    RuleDef(
        "AST001",
        "Python syntax error",
        "error",
        "Parses changed Python files with the standard-library AST and reports syntax errors on added lines.",
        "Fix the syntax error so the module can be imported and tested.",
        confidence="high",
    ),
    RuleDef(
        "AST002",
        "Mutable default argument",
        "warning",
        "Detects Python function defaults that are mutable literals (list, dict, set, or comprehension).",
        "Use None as the default and create the mutable value inside the function body.",
        confidence="high",
    ),
    RuleDef(
        "AST003",
        "Silent broad or bare exception handler",
        "warning",
        "Detects bare except: or except Exception: blocks with pass-only bodies and empty JS/TS/Java/C# catch blocks.",
        "Catch specific exceptions and handle, log, or re-raise instead of silently swallowing errors.",
        confidence="high",
    ),
    RuleDef(
        "AST004",
        "Unreachable statement after control-flow exit",
        "warning",
        "Detects statements placed directly after return, raise, break, or continue in the same Python block.",
        "Remove dead code or fix control flow so every statement is intentionally reachable.",
        confidence="high",
    ),
    RuleDef(
        "QLT001",
        "Merge conflict marker added",
        "error",
        "Detects unresolved merge conflict markers in added lines.",
        "Resolve the conflict and remove the marker before committing.",
        confidence="high",
    ),
    RuleDef(
        "QLT002",
        "Placeholder or TODO marker added",
        "warning",
        "Detects TODO/FIXME/HACK/XXX markers and unimplemented stubs in added code.",
        "Resolve the marker before merge or track it in an issue.",
        confidence="high",
    ),
    RuleDef(
        "QLT003",
        "Debug statement added",
        "warning",
        "Detects debugger calls and breakpoints left in added code.",
        "Remove the debugger statement before merging.",
        confidence="high",
    ),
    RuleDef(
        "RSK001",
        "Large change",
        "warning",
        "Flags changes exceeding the configured file or changed-line review budget.",
        "Split the change into smaller, reviewable units.",
        confidence="medium",
    ),
    RuleDef(
        "DEP001",
        "Lockfile changed without manifest",
        "info",
        "Flags lockfile edits that are not accompanied by a change to the package manifest.",
        "Verify lockfile changes are intentional and match the manifest.",
        confidence="medium",
    ),
    RuleDef(
        "DEP002",
        "Unpinned or direct-URL dependency added",
        "warning",
        "Flags direct non-HTTPS URLs, unpinned wildcard specifiers, or insecure index URLs added to manifests (signal only, not CVE data).",
        "Pin dependency versions cleanly and fetch packages over verified TLS registries.",
        confidence="medium",
    ),
    RuleDef(
        "REPO001",
        "README missing",
        "warning",
        "Checks that the repository root has a README documenting the project.",
        "Add a root README.md explaining what the repository does and how to run it.",
        confidence="high",
    ),
    RuleDef(
        "ROT001",
        "Stale file path reference in docs or instructions",
        "warning",
        "Detects backticked or quoted repository-relative file paths in documentation or agent instructions that do not exist in the repository.",
        "Update the referenced path to match the current repository layout or remove the stale reference.",
        confidence="high",
    ),
    RuleDef(
        "ROT002",
        "Stale symbol or signature reference in context",
        "warning",
        "Detects removed or renamed symbol mentions and function call or signature arity mismatches in documentation or instructions.",
        "Update the documentation or instruction reference to match the current symbol names and parameter signatures.",
        confidence="high",
    ),
    RuleDef(
        "ROT003",
        "Version or script reference drift",
        "info",
        "Detects stale script references relative to package.json/Makefile or stale explicit version pins relative to pyproject.toml/__version__.",
        "Synchronize documented scripts, commands, and version references with current manifests and package metadata.",
        confidence="medium",
    ),
    RuleDef(
        "ROT004",
        "Contradictory tool or workflow directives",
        "warning",
        "Detects conflicting tool, package manager, test runner, or workflow directives across documentation and agent instructions.",
        "Reconcile contradictory directives across documentation and agent instruction files so guidance is consistent.",
        confidence="medium",
    ),
)

RULES: dict[str, RuleDef] = {rule.id: rule for rule in _DEFS}


def get_rule(rule_id: str) -> RuleDef:
    """Look up a rule definition by ID."""

    return RULES[rule_id]


def rule_metadata(rule: RuleDef) -> dict[str, object]:
    """Return the JSON-serializable catalog description for one rule."""

    return {
        "id": rule.id,
        "title": rule.title,
        "severity": rule.severity,
        "category": rule.category,
        "summary": rule.summary,
        "fix": rule.fix,
        "confidence": rule.confidence,
    }


def rules_in_display_order() -> list[RuleDef]:
    """Return rules ordered deterministically by severity descending then rule ID."""

    return sorted(RULES.values(), key=lambda r: (-SEVERITY_ORDER[r.severity], r.id))
