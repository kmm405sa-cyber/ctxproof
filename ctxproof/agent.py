"""Agent verification engine: task contracts, claims, deterministic evidence and verdicts.

A contract is a TOML policy file supplied by the user or CI pipeline. Claims are
never taken on trust: each claim is mapped to a deterministic check whose
outcome is ``verified``, ``refuted`` or ``unverified``. Commands declared in a
contract are executed only when ``run_checks=True`` (CLI: ``--run-checks``),
without a shell and without capturing command output.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from . import __version__, astpy
from .catalog import SEVERITY_ORDER
from .paths import is_doc_path, repo_path, suffix
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction
from .textsafe import clean_inline

if TYPE_CHECKING:
    from .config import Config
    from .model import Report

AGENT_SCHEMA_VERSION = 1
MAX_CONTRACT_BYTES = 1024 * 1024
MAX_COMMAND_TIMEOUT = 300
DEFAULT_COMMAND_TIMEOUT = 120
MAX_OUTPUT_TEXT = 2 * 1024 * 1024

CLAIM_KINDS: tuple[str, ...] = (
    "file_changed",
    "file_exists",
    "symbol_defined",
    "test_passes",
    "docs_updated",
    "no_findings",
)
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_TOP = frozenset({"schema", "task", "claims"})
_ALLOWED_TASK = frozenset({"id", "title", "description"})
_COMMON_CLAIM_KEYS = frozenset({"id", "statement", "kind", "required"})
_KIND_KEYS: dict[str, frozenset[str]] = {
    "file_changed": frozenset({"path"}),
    "file_exists": frozenset({"path"}),
    "symbol_defined": frozenset({"path", "symbol"}),
    "test_passes": frozenset({"command", "timeout"}),
    "docs_updated": frozenset({"path"}),
    "no_findings": frozenset({"severity"}),
}

CONTRACT_TEMPLATE = """# ctxproof agent contract (schema 1)
# A contract states what an agent or author claims about a change. Every
# required claim is checked deterministically; claims are never taken on trust.
# Run: ctxproof agent verify --contract .ctxproof-contract.toml --run-checks

schema = 1

[task]
id = "replace-with-task-id"
title = "Describe the task"
description = "What the change is supposed to deliver."

# Add one or more claim tables. Examples:
#
# [[claims]]
# id = "C1"
# statement = "The new validation function exists"
# kind = "symbol_defined"
# path = "src/orders.py"
# symbol = "validate_order"
#
# [[claims]]
# id = "C2"
# statement = "The orders module was changed"
# kind = "file_changed"
# path = "src/orders.py"
#
# [[claims]]
# id = "C3"
# statement = "Documentation was updated"
# kind = "docs_updated"
# path = "docs/*.md"
#
# [[claims]]
# id = "C4"
# statement = "The unit test suite passes"
# kind = "test_passes"
# command = ["python", "-m", "unittest", "discover", "-s", "tests"]
# timeout = 120
# required = true
#
# [[claims]]
# id = "C5"
# statement = "No blocking findings remain"
# kind = "no_findings"
# severity = "error"
"""


class ContractError(Exception):
    """Raised when a contract file is missing, malformed or invalid."""


@dataclass(frozen=True)
class ClaimSpec:
    id: str
    statement: str
    kind: str
    required: bool = True
    path: str | None = None
    symbol: str | None = None
    command: tuple[str, ...] = ()
    timeout: int = DEFAULT_COMMAND_TIMEOUT
    severity: str = "error"


@dataclass(frozen=True)
class Contract:
    id: str
    title: str
    description: str
    claims: tuple[ClaimSpec, ...]
    path: Path | None = None
    sha256: str = ""


@dataclass(frozen=True)
class ClaimResult:
    id: str
    kind: str
    statement: str
    required: bool
    status: str  # verified | refuted | unverified
    reason: str
    evidence: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "statement": self.statement,
            "required": self.required,
            "status": self.status,
            "reason": self.reason,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class VerificationResult:
    contract_id: str
    contract_title: str
    contract_sha256: str
    verdict: str  # verified | failed | unverified
    claims: tuple[ClaimResult, ...]

    @property
    def counts(self) -> dict[str, int]:
        return {
            "verified": sum(1 for claim in self.claims if claim.status == "verified"),
            "refuted": sum(1 for claim in self.claims if claim.status == "refuted"),
            "unverified": sum(1 for claim in self.claims if claim.status == "unverified"),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "contract": {
                "id": self.contract_id,
                "title": self.contract_title,
                "sha256": self.contract_sha256,
            },
            "verdict": self.verdict,
            "summary": {
                **self.counts,
                "total": len(self.claims),
                "required": sum(1 for claim in self.claims if claim.required),
            },
            "claims": [claim.to_dict() for claim in self.claims],
        }


def _validate_rel_pattern(value: object, *, where: str, field: str, allow_glob: bool) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{where}: '{field}' must be a non-empty string")
    normalized = value.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    pure = PurePosixPath(normalized)
    if not normalized or not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        raise ContractError(f"{where}: '{field}' must be relative to the repository")
    if any(part in {"..", ""} for part in pure.parts):
        raise ContractError(f"{where}: '{field}' must not contain '..'")
    if not allow_glob and any(ch in normalized for ch in "*?["):
        raise ContractError(f"{where}: '{field}' must be a literal path (no glob characters)")
    return pure.as_posix()


def parse_contract(data: dict, *, source: str = "contract") -> Contract:
    """Validate and convert a parsed TOML document into a :class:`Contract`."""

    unknown_top = sorted(set(data) - _ALLOWED_TOP)
    if unknown_top:
        raise ContractError(f"{source}: unknown top-level key(s): {', '.join(unknown_top)}")
    if "schema" in data and data["schema"] != 1:
        raise ContractError(f"{source}: unsupported contract schema {data['schema']!r} (expected 1)")
    task = data.get("task")
    if not isinstance(task, dict):
        raise ContractError(f"{source}: missing [task] table")
    unknown_task = sorted(set(task) - _ALLOWED_TASK)
    if unknown_task:
        raise ContractError(f"{source}: unknown key(s) in [task]: {', '.join(unknown_task)}")
    task_id = task.get("id")
    if not isinstance(task_id, str) or not _ID_RE.match(task_id.strip()):
        raise ContractError(f"{source}: [task].id must match {_ID_RE.pattern}")
    title = task.get("title", "")
    description = task.get("description", "")
    if not isinstance(title, str) or len(title) > 200:
        raise ContractError(f"{source}: [task].title must be a string of at most 200 characters")
    if not isinstance(description, str) or len(description) > 1000:
        raise ContractError(
            f"{source}: [task].description must be a string of at most 1000 characters"
        )

    raw_claims = data.get("claims")
    if not isinstance(raw_claims, list) or not raw_claims:
        raise ContractError(f"{source}: contract must define at least one [[claims]] entry")

    claims: list[ClaimSpec] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(raw_claims, start=1):
        where = f"{source}: claims[{index}]"
        if not isinstance(raw, dict):
            raise ContractError(f"{where} must be a table")
        claim_id = raw.get("id")
        if not isinstance(claim_id, str) or not _ID_RE.match(claim_id.strip()):
            raise ContractError(f"{where}: 'id' must match {_ID_RE.pattern}")
        claim_id = claim_id.strip()
        if claim_id in seen_ids:
            raise ContractError(f"{where}: duplicate claim id '{claim_id}'")
        seen_ids.add(claim_id)
        kind = raw.get("kind")
        if not isinstance(kind, str) or kind not in CLAIM_KINDS:
            raise ContractError(
                f"{where}: 'kind' must be one of: {', '.join(CLAIM_KINDS)}"
            )
        statement = raw.get("statement")
        if not isinstance(statement, str) or not statement.strip() or len(statement) > 500:
            raise ContractError(f"{where}: 'statement' must be a non-empty string (max 500 chars)")
        required = raw.get("required", True)
        if not isinstance(required, bool):
            raise ContractError(f"{where}: 'required' must be a boolean")
        allowed = _COMMON_CLAIM_KEYS | _KIND_KEYS[kind]
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise ContractError(f"{where}: unknown key(s) for kind '{kind}': {', '.join(unknown)}")

        kwargs: dict[str, object] = {
            "id": claim_id,
            "statement": " ".join(statement.split()),
            "kind": kind,
            "required": required,
        }
        if kind in {"file_changed", "docs_updated"}:
            if "path" in raw:
                kwargs["path"] = _validate_rel_pattern(
                    raw["path"], where=where, field="path", allow_glob=True
                )
            elif kind == "file_changed":
                raise ContractError(f"{where}: 'path' is required for kind '{kind}'")
        elif kind in {"file_exists", "symbol_defined"}:
            if "path" not in raw:
                raise ContractError(f"{where}: 'path' is required for kind '{kind}'")
            kwargs["path"] = _validate_rel_pattern(
                raw["path"], where=where, field="path", allow_glob=False
            )
            if kind == "symbol_defined":
                symbol = raw.get("symbol")
                if not isinstance(symbol, str) or not _SYMBOL_RE.match(symbol):
                    raise ContractError(f"{where}: 'symbol' must be a simple identifier")
                kwargs["symbol"] = symbol
        elif kind == "test_passes":
            command = raw.get("command")
            if (
                not isinstance(command, list)
                or not command
                or len(command) > 64
                or any(not isinstance(part, str) or not part or len(part) > 4096 for part in command)
                or not command[0].strip()
            ):
                raise ContractError(
                    f"{where}: 'command' must be a non-empty array of non-empty strings"
                )
            kwargs["command"] = tuple(command)
            timeout = raw.get("timeout", DEFAULT_COMMAND_TIMEOUT)
            if isinstance(timeout, bool) or not isinstance(timeout, int) or not (
                1 <= timeout <= MAX_COMMAND_TIMEOUT
            ):
                raise ContractError(
                    f"{where}: 'timeout' must be an integer between 1 and {MAX_COMMAND_TIMEOUT}"
                )
            kwargs["timeout"] = timeout
        elif kind == "no_findings":
            severity = raw.get("severity", "error")
            if severity not in ("error", "warning", "info"):
                raise ContractError(f"{where}: 'severity' must be error, warning or info")
            kwargs["severity"] = severity
        claims.append(ClaimSpec(**kwargs))  # type: ignore[arg-type]

    if not any(claim.required for claim in claims):
        raise ContractError(f"{source}: at least one required claim is needed for a verdict")
    return Contract(
        id=task_id.strip(),
        title=" ".join(title.split()),
        description=" ".join(description.split()),
        claims=tuple(claims),
    )


def load_contract(path: Path) -> Contract:
    """Read and validate a contract file, recording its content digest."""

    if not path.is_file():
        raise ContractError(f"contract file not found: {path}")
    try:
        if path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractError(f"contract file is larger than {MAX_CONTRACT_BYTES} bytes")
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except ContractError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise ContractError(f"cannot read contract {path}: {exc}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ContractError(f"invalid TOML in {path}: {exc}") from exc
    contract = parse_contract(data, source=str(path))
    return Contract(
        id=contract.id,
        title=contract.title,
        description=contract.description,
        claims=contract.claims,
        path=path,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


class _EngineReader:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, str | None] = {}

    def read(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        text: str | None = None
        target = repo_path(self.root, rel)
        if target is not None:
            try:
                if target.is_file() and target.stat().st_size <= MAX_OUTPUT_TEXT:
                    data = target.read_bytes()
                    if b"\0" not in data[:8000]:
                        text = data.decode("utf-8", errors="replace")
            except OSError:
                text = None
        self._cache[rel] = text
        return text

    def exists(self, rel: str) -> bool:
        target = repo_path(self.root, rel)
        if target is None:
            return False
        try:
            return target.is_file()
        except OSError:
            return False


def _glob_match(path: str, pattern: str | None) -> bool:
    if pattern is None:
        return True
    return fnmatch.fnmatch(path, pattern)


def _result(
    claim: ClaimSpec,
    status: str,
    reason: str,
    evidence: dict[str, object],
) -> ClaimResult:
    return ClaimResult(
        id=claim.id,
        kind=claim.kind,
        statement=claim.statement,
        required=claim.required,
        status=status,
        reason=reason,
        evidence=evidence,
    )


def _check_symbol_defined(claim: ClaimSpec, reader: _EngineReader) -> ClaimResult:
    path = claim.path or ""
    symbol = claim.symbol or ""
    text = reader.read(path)
    if text is None:
        return _result(
            claim, "refuted", "file is missing, binary, oversized or outside the repository",
            {"kind": "symbol", "path": path, "symbol": symbol, "found": False},
        )
    ext = suffix(path)
    if ext in {".py", ".pyi"}:
        parsed = astpy.parse_source(text)
        if parsed.tree is None:
            return _result(
                claim,
                "refuted",
                "file could not be parsed as Python"
                + (f" (line {parsed.error_line})" if parsed.error_line else ""),
                {"kind": "ast", "path": path, "symbol": symbol, "found": False},
            )
        symbols = astpy.defined_symbols(parsed.tree)
        found = symbol in symbols
        reason = (
            f"symbol '{symbol}' is defined at module top level"
            if found
            else f"symbol '{symbol}' is not defined at module top level"
        )
        return _result(
            claim,
            "verified" if found else "refuted",
            reason,
            {
                "kind": "ast",
                "path": path,
                "symbol": symbol,
                "found": found,
                "line": symbols.get(symbol),
            },
        )
    if supports_symbol_extraction(path):
        found = symbol in defined_symbols_in_text(path, text)
        return _result(
            claim,
            "verified" if found else "refuted",
            f"symbol '{symbol}' {'found' if found else 'not found'} by line-pattern extractor",
            {"kind": "line-pattern", "path": path, "symbol": symbol, "found": found},
        )
    return _result(
        claim,
        "unverified",
        f"no symbol extractor is available for '{ext or 'extensionless'}' files",
        {"kind": "unsupported", "path": path, "symbol": symbol, "found": None},
    )


def _check_test_passes(claim: ClaimSpec, root: Path, run_checks: bool) -> ClaimResult:
    command = list(claim.command)
    base_evidence: dict[str, object] = {
        "kind": "command",
        "command": command,
        "timeout_seconds": claim.timeout,
        "executed": False,
    }
    if not run_checks:
        return _result(
            claim,
            "unverified",
            "command execution not permitted; re-run with --run-checks to execute contract checks",
            base_evidence,
        )
    executable = command[0]
    if os.path.sep in executable or (os.path.altsep and os.path.altsep in executable):
        # Relative executable paths must stay inside the repository.
        if not os.path.isabs(executable) and repo_path(root, executable.replace("\\", "/")) is None:
            return _result(
                claim,
                "unverified",
                "relative executable path escapes the repository",
                base_evidence,
            )
    try:
        proc = subprocess.run(
            command,
            cwd=str(root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            timeout=claim.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _result(
            claim,
            "refuted",
            f"command timed out after {claim.timeout}s",
            {**base_evidence, "executed": True, "exit_code": None, "timed_out": True},
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        return _result(
            claim,
            "unverified",
            f"command could not be started ({type(exc).__name__})",
            {**base_evidence, "exit_code": None, "timed_out": False},
        )
    passed = proc.returncode == 0
    return _result(
        claim,
        "verified" if passed else "refuted",
        f"command exited with status {proc.returncode}",
        {
            **base_evidence,
            "executed": True,
            "exit_code": proc.returncode,
            "timed_out": False,
        },
    )


def verify_contract(
    root: Path,
    contract: Contract,
    report: "Report",
    *,
    run_checks: bool = False,
) -> VerificationResult:
    """Evaluate every claim in ``contract`` against the repository and scan report."""

    reader = _EngineReader(root)
    touched = report.changes.paths()
    results: list[ClaimResult] = []

    for claim in contract.claims:
        if claim.kind == "file_changed":
            matched = sorted(path for path in touched if _glob_match(path, claim.path))
            results.append(
                _result(
                    claim,
                    "verified" if matched else "refuted",
                    f"{len(matched)} changed path(s) match '{claim.path}'",
                    {"kind": "change-set", "path": claim.path, "matched": matched},
                )
            )
        elif claim.kind == "file_exists":
            path = claim.path or ""
            exists = reader.exists(path)
            results.append(
                _result(
                    claim,
                    "verified" if exists else "refuted",
                    f"file '{path}' {'exists' if exists else 'does not exist'} in the working tree",
                    {"kind": "repository", "path": path, "exists": exists},
                )
            )
        elif claim.kind == "symbol_defined":
            results.append(_check_symbol_defined(claim, reader))
        elif claim.kind == "test_passes":
            results.append(_check_test_passes(claim, root, run_checks))
        elif claim.kind == "docs_updated":
            matched = sorted(
                path
                for path in touched
                if is_doc_path(path) and _glob_match(path, claim.path)
            )
            results.append(
                _result(
                    claim,
                    "verified" if matched else "refuted",
                    f"{len(matched)} documentation path(s) changed"
                    + (f" matching '{claim.path}'" if claim.path else ""),
                    {"kind": "change-set", "path": claim.path, "matched": matched},
                )
            )
        elif claim.kind == "no_findings":
            threshold = SEVERITY_ORDER[claim.severity]
            offending = sorted(
                (
                    finding
                    for finding in report.findings
                    if SEVERITY_ORDER[finding.severity] >= threshold
                ),
                key=lambda finding: finding.sort_key(),
            )
            verified = not offending
            evidence: dict[str, object] = {
                "kind": "scan",
                "severity": claim.severity,
                "matching_findings": len(offending),
                "rule_ids": sorted({finding.rule for finding in offending}),
                "fingerprints": [finding.fingerprint for finding in offending],
            }
            results.append(
                _result(
                    claim,
                    "verified" if verified else "refuted",
                    f"{len(offending)} finding(s) at or above '{claim.severity}'",
                    evidence,
                )
            )
        else:  # pragma: no cover - parse_contract rejects unknown kinds
            results.append(
                _result(claim, "unverified", "unsupported claim kind", {"kind": "unsupported"})
            )

    required = [result for result in results if result.required]
    if any(result.status == "refuted" for result in required):
        verdict = "failed"
    elif any(result.status == "unverified" for result in required):
        verdict = "unverified"
    else:
        verdict = "verified"
    return VerificationResult(
        contract_id=contract.id,
        contract_title=contract.title,
        contract_sha256=contract.sha256,
        verdict=verdict,
        claims=tuple(results),
    )


# ------------------------------------------------------------------- rendering

_VERDICT_STYLE = {
    "verified": ("VERIFIED", "bright_green"),
    "failed": ("FAILED", "bright_red"),
    "unverified": ("UNVERIFIED", "bright_yellow"),
}
_STATUS_STYLE = {
    "verified": ("PASS", "bright_green"),
    "refuted": ("FAIL", "bright_red"),
    "unverified": ("UNKN", "bright_yellow"),
}


def render_agent_text(result: VerificationResult, *, color: bool = False) -> str:
    from .render import _style

    label, color_name = _VERDICT_STYLE[result.verdict]
    separator = _style("\u00b7", "dim", color=color)
    lines = [
        f"{_style('ctxproof', 'bold', 'bright_cyan', color=color)} "
        f"{_style(f'v{__version__}', 'dim', color=color)} "
        f"{separator} agent verification",
        "",
        f"  {'Contract'.ljust(11)}{clean_inline(result.contract_id)}"
        + (f" \u2014 {clean_inline(result.contract_title)}" if result.contract_title else ""),
        f"  {'Digest'.ljust(11)}{result.contract_sha256[:16]}",
        f"  {'Verdict'.ljust(11)}{_style(label, color_name, 'bold', color=color)}",
        "",
    ]
    for claim in result.claims:
        status_label, status_color = _STATUS_STYLE[claim.status]
        badge = _style(status_label.ljust(4), status_color, "bold", color=color)
        required = "required" if claim.required else "optional"
        lines.append(
            f"  {badge}  {claim.id}  {claim.kind}  {_style(f'({required})', 'dim', color=color)}"
        )
        lines.append(f"        claim:  {clean_inline(claim.statement)}")
        lines.append(f"        reason: {clean_inline(claim.reason)}")
        lines.append("")
    counts = result.counts
    lines.append(
        f"  {counts['verified']} verified \u00b7 {counts['refuted']} refuted "
        f"\u00b7 {counts['unverified']} unverified"
    )
    lines.append(
        "  Verdict is derived from deterministic evidence, not from agent statements."
    )
    return "\n".join(lines) + "\n"


def render_agent_markdown(result: VerificationResult) -> str:
    from .render import _md_code, _md_text

    label = result.verdict.upper()
    lines = [
        "# ctxproof agent verification",
        "",
        f"**Verdict:** `{label}` \u00b7 **Contract:** {_md_code(result.contract_id)} "
        f"\u00b7 **Digest:** `{result.contract_sha256[:16]}`",
        "",
    ]
    if result.contract_title:
        lines.extend([f"_{_md_text(result.contract_title)}_", ""])
    lines.extend(
        [
            "| Claim | Kind | Required | Status | Reason |",
            "|---|---|---|---|---|",
        ]
    )
    for claim in result.claims:
        lines.append(
            f"| {_md_code(claim.id)} | {_md_text(claim.kind)} "
            f"| {'yes' if claim.required else 'no'} | {_md_code(claim.status)} "
            f"| {_md_text(claim.reason)} |"
        )
    lines.append("")
    lines.append("## Claim statements")
    lines.append("")
    for claim in result.claims:
        lines.append(f"- {_md_code(claim.id)}: {_md_text(claim.statement)}")
    lines.append("")
    counts = result.counts
    lines.append(
        f"_{counts['verified']} verified \u00b7 {counts['refuted']} refuted "
        f"\u00b7 {counts['unverified']} unverified._"
    )
    return "\n".join(lines).rstrip() + "\n"


def render_agent_json(result: VerificationResult) -> str:
    import json

    payload = {
        "tool": "ctxproof",
        "version": __version__,
        "schema": AGENT_SCHEMA_VERSION,
        "result": result.to_dict(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_agent(result: VerificationResult, fmt: str = "text", *, color: bool = False) -> str:
    if fmt == "text":
        return render_agent_text(result, color=color)
    if fmt == "json":
        return render_agent_json(result)
    if fmt == "markdown":
        return render_agent_markdown(result)
    raise ValueError(f"unknown agent output format: {fmt}")
