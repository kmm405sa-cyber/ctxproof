"""Agent verification engine: task contracts, structured claims, and verdicts.

A contract is a TOML policy file supplied by the user, agent, or CI pipeline.
Claims are never taken on trust: each claim evaluates deterministically against
repository state, diffs, ASTs, structured test evidence, and scan results.
Repository-controlled contracts never self-authorize execution; only explicit
operator authorization (``--run-checks`` permitted by active policy) executes
contract commands under :mod:`ctxproof.execsec`.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from . import __version__, astpy
from .budgets import DEFAULT_BUDGET
from .catalog import SEVERITY_ORDER
from .execsec import ExecutionPolicy, ExecutionSecurityError
from .gitio import head_commit, run_git
from .paths import is_doc_path, posix, repo_path, safe_read_bytes, suffix
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction
from .test_evidence import run_and_collect_test_evidence
from .textsafe import clean_inline

if TYPE_CHECKING:
    from .model import Report
    from .policy import TrustedPolicy

AGENT_SCHEMA_VERSION = 1
MAX_CONTRACT_BYTES = DEFAULT_BUDGET.max_contract_bytes
MAX_COMMAND_TIMEOUT = 300
DEFAULT_COMMAND_TIMEOUT = 120
MAX_OUTPUT_TEXT = DEFAULT_BUDGET.max_file_bytes

VERIFICATION_STATES: tuple[str, ...] = (
    "VERIFIED",
    "PARTIALLY_VERIFIED",
    "FAILED",
    "INCONCLUSIVE",
    "UNVERIFIABLE",
    "POLICY_VIOLATION",
    "NOT_APPLICABLE",
)

CLAIM_KINDS: tuple[str, ...] = (
    "file_changed",
    "file_exists",
    "symbol_defined",
    "test_passes",
    "docs_updated",
    "no_findings",
    "file_removed",
    "file_unchanged",
    "scope_respected",
    "content_changed",
    "symbol_removed",
    "signature_changed",
    "api_compatible",
    "dependency_changed",
    "config_changed",
)

_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_ALLOWED_TOP = frozenset({"schema", "task", "claims", "scope", "execution"})
_ALLOWED_TASK = frozenset({"id", "title", "description"})
_ALLOWED_SCOPE = frozenset({"allowed_paths", "forbidden_paths"})
_ALLOWED_EXECUTION = frozenset({"requires_checks", "sandbox_hint"})
_COMMON_CLAIM_KEYS = frozenset({"id", "statement", "kind", "required"})
_KIND_KEYS: dict[str, frozenset[str]] = {
    "file_changed": frozenset({"path"}),
    "file_exists": frozenset({"path"}),
    "symbol_defined": frozenset({"path", "symbol"}),
    "test_passes": frozenset(
        {"command", "timeout", "min_tests", "test_name", "report_path", "report_format", "require_structured", "allow_empty"}
    ),
    "docs_updated": frozenset({"path"}),
    "no_findings": frozenset({"severity"}),
    "file_removed": frozenset({"path"}),
    "file_unchanged": frozenset({"path"}),
    "scope_respected": frozenset({"allowed_paths", "forbidden_paths"}),
    "content_changed": frozenset({"path", "pattern"}),
    "symbol_removed": frozenset({"path", "symbol"}),
    "signature_changed": frozenset({"path", "symbol"}),
    "api_compatible": frozenset({"path"}),
    "dependency_changed": frozenset({"path", "package"}),
    "config_changed": frozenset({"path", "key"}),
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
    pattern: str | None = None
    package: str | None = None
    config_key: str | None = None
    allowed_paths: tuple[str, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    min_tests: int | None = None
    test_name: str | None = None
    report_path: str | None = None
    report_format: str = "auto"
    require_structured: bool = False
    allow_empty: bool = False


@dataclass(frozen=True)
class Contract:
    id: str
    title: str
    description: str
    claims: tuple[ClaimSpec, ...]
    schema: int = 1
    allowed_paths: tuple[str, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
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
    state: str = "INCONCLUSIVE"
    evidence_source: str = "repository"
    confidence_limitations: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "statement": self.statement,
            "required": self.required,
            "status": self.status,
            "state": self.state,
            "reason": self.reason,
            "evidence_source": self.evidence_source,
            "confidence_limitations": self.confidence_limitations,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class VerificationResult:
    contract_id: str
    contract_title: str
    contract_sha256: str
    verdict: str  # verified | failed | unverified
    claims: tuple[ClaimResult, ...]
    verification_state: str = ""

    @property
    def effective_state(self) -> str:
        if self.verification_state in VERIFICATION_STATES:
            return self.verification_state
        required = [c for c in self.claims if c.required]
        if any(c.status == "refuted" for c in required):
            return "FAILED"
        unv_req = [c for c in required if c.status == "unverified"]
        if unv_req:
            if all(c.state == "UNVERIFIABLE" for c in unv_req):
                return "UNVERIFIABLE"
            return "INCONCLUSIVE"
        optional_bad = [
            c for c in self.claims if not c.required and c.status != "verified" and c.state != "NOT_APPLICABLE"
        ]
        if optional_bad:
            return "PARTIALLY_VERIFIED"
        return "VERIFIED"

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
            "verification_state": self.effective_state,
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


def _validate_pattern_list(raw: object, *, where: str, field: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or any(not isinstance(item, str) or not item.strip() for item in raw):
        raise ContractError(f"{where}: '{field}' must be a list of non-empty globs")
    return tuple(_validate_rel_pattern(item, where=where, field=field, allow_glob=True) for item in raw)


def parse_contract(data: dict, *, source: str = "contract") -> Contract:
    """Validate and convert a parsed TOML document into a :class:`Contract`."""

    unknown_top = sorted(set(data) - _ALLOWED_TOP)
    if unknown_top:
        raise ContractError(f"{source}: unknown top-level key(s): {', '.join(unknown_top)}")
    schema_val = data.get("schema", 1)
    if schema_val not in (1, 2):
        raise ContractError(f"{source}: unsupported contract schema {schema_val!r} (expected 1 or 2)")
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

    scope_allowed: tuple[str, ...] = ()
    scope_forbidden: tuple[str, ...] = ()
    if "scope" in data:
        if schema_val < 2:
            raise ContractError(f"{source}: [scope] requires contract schema = 2")
        scope = data["scope"]
        if not isinstance(scope, dict):
            raise ContractError(f"{source}: [scope] must be a table")
        unknown_scope = sorted(set(scope) - _ALLOWED_SCOPE)
        if unknown_scope:
            raise ContractError(f"{source}: unknown key(s) in [scope]: {', '.join(unknown_scope)}")
        scope_allowed = _validate_pattern_list(scope.get("allowed_paths"), where=f"{source}: [scope]", field="allowed_paths")
        scope_forbidden = _validate_pattern_list(scope.get("forbidden_paths"), where=f"{source}: [scope]", field="forbidden_paths")

    if "execution" in data:
        if schema_val < 2:
            raise ContractError(f"{source}: [execution] requires contract schema = 2")
        exec_tbl = data["execution"]
        if not isinstance(exec_tbl, dict):
            raise ContractError(f"{source}: [execution] must be a table")
        unknown_exec = sorted(set(exec_tbl) - _ALLOWED_EXECUTION)
        if unknown_exec:
            raise ContractError(f"{source}: unknown key(s) in [execution]: {', '.join(unknown_exec)}")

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
        if kind in {"file_changed", "docs_updated", "file_removed", "file_unchanged"}:
            if "path" in raw:
                kwargs["path"] = _validate_rel_pattern(
                    raw["path"], where=where, field="path", allow_glob=True
                )
            elif kind != "docs_updated":
                raise ContractError(f"{where}: 'path' is required for kind '{kind}'")
        elif kind in {"file_exists", "symbol_defined", "symbol_removed", "signature_changed", "api_compatible"}:
            if "path" not in raw:
                raise ContractError(f"{where}: 'path' is required for kind '{kind}'")
            kwargs["path"] = _validate_rel_pattern(
                raw["path"], where=where, field="path", allow_glob=False
            )
            if kind in {"symbol_defined", "symbol_removed", "signature_changed"}:
                symbol = raw.get("symbol")
                if not isinstance(symbol, str) or not _SYMBOL_RE.match(symbol):
                    raise ContractError(f"{where}: 'symbol' must be a simple identifier")
                kwargs["symbol"] = symbol
        elif kind == "content_changed":
            if "path" not in raw:
                raise ContractError(f"{where}: 'path' is required for kind 'content_changed'")
            kwargs["path"] = _validate_rel_pattern(raw["path"], where=where, field="path", allow_glob=False)
            pattern = raw.get("pattern")
            if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
                raise ContractError(f"{where}: 'pattern' must be a non-empty string (<= 256 chars)")
            kwargs["pattern"] = pattern
        elif kind == "scope_respected":
            allowed_raw = raw.get("allowed_paths")
            forbidden_raw = raw.get("forbidden_paths")
            kwargs["allowed_paths"] = (
                _validate_pattern_list(allowed_raw, where=where, field="allowed_paths")
                if "allowed_paths" in raw
                else scope_allowed
            )
            kwargs["forbidden_paths"] = (
                _validate_pattern_list(forbidden_raw, where=where, field="forbidden_paths")
                if "forbidden_paths" in raw
                else scope_forbidden
            )
            if not kwargs["allowed_paths"] and not kwargs["forbidden_paths"]:
                raise ContractError(f"{where}: 'scope_respected' requires allowed_paths and/or forbidden_paths")
        elif kind == "dependency_changed":
            if "path" not in raw:
                raise ContractError(f"{where}: 'path' is required for kind 'dependency_changed'")
            kwargs["path"] = _validate_rel_pattern(raw["path"], where=where, field="path", allow_glob=False)
            pkg = raw.get("package")
            if not isinstance(pkg, str) or not pkg.strip() or len(pkg) > 128:
                raise ContractError(f"{where}: 'package' must be a non-empty package name")
            kwargs["package"] = pkg.strip()
        elif kind == "config_changed":
            if "path" not in raw:
                raise ContractError(f"{where}: 'path' is required for kind 'config_changed'")
            kwargs["path"] = _validate_rel_pattern(raw["path"], where=where, field="path", allow_glob=False)
            key = raw.get("key")
            if not isinstance(key, str) or not key.strip() or len(key) > 200:
                raise ContractError(f"{where}: 'key' must be a non-empty config key")
            kwargs["config_key"] = key.strip()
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
            if "min_tests" in raw:
                mt = raw["min_tests"]
                if isinstance(mt, bool) or not isinstance(mt, int) or mt < 1:
                    raise ContractError(f"{where}: 'min_tests' must be a positive integer")
                kwargs["min_tests"] = mt
            if "test_name" in raw:
                tn = raw["test_name"]
                if not isinstance(tn, str) or not tn.strip():
                    raise ContractError(f"{where}: 'test_name' must be a non-empty string")
                kwargs["test_name"] = tn.strip()
            if "report_path" in raw:
                kwargs["report_path"] = _validate_rel_pattern(
                    raw["report_path"], where=where, field="report_path", allow_glob=False
                )
            if "report_format" in raw:
                rf = raw["report_format"]
                if rf not in ("auto", "junit", "junit-xml", "tap"):
                    raise ContractError(f"{where}: invalid report_format {rf!r}")
                kwargs["report_format"] = rf
            if "require_structured" in raw:
                if not isinstance(raw["require_structured"], bool):
                    raise ContractError(f"{where}: 'require_structured' must be a boolean")
                kwargs["require_structured"] = raw["require_structured"]
            if "allow_empty" in raw:
                if not isinstance(raw["allow_empty"], bool):
                    raise ContractError(f"{where}: 'allow_empty' must be a boolean")
                kwargs["allow_empty"] = raw["allow_empty"]
        elif kind == "no_findings":
            severity = raw.get("severity", "error")
            if severity not in ("error", "warning", "info"):
                raise ContractError(f"{where}: 'severity' must be error, warning or info")
            kwargs["severity"] = severity

        claims.append(ClaimSpec(**kwargs))  # type: ignore[arg-type]

    if not any(claim.required for claim in claims):
        raise ContractError(f"{source}: at least one required claim is needed for a verdict")
    canonical_sha = hashlib.sha256(
        json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return Contract(
        id=task_id.strip(),
        title=" ".join(title.split()),
        description=" ".join(description.split()),
        claims=tuple(claims),
        schema=schema_val,
        allowed_paths=scope_allowed,
        forbidden_paths=scope_forbidden,
        sha256=canonical_sha,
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
        schema=contract.schema,
        allowed_paths=contract.allowed_paths,
        forbidden_paths=contract.forbidden_paths,
        path=path,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


class _EngineReader:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, str | None] = {}
        self._head_cache: dict[str, str | None] = {}

    def read(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        data = safe_read_bytes(self.root, rel, max_bytes=MAX_OUTPUT_TEXT)
        text: str | None = None
        if data is not None and b"\0" not in data[:8000]:
            text = data.decode("utf-8", errors="replace")
        self._cache[rel] = text
        return text

    def read_head(self, rel: str) -> str | None:
        if rel in self._head_cache:
            return self._head_cache[rel]
        text: str | None = None
        if head_commit(self.root) is not None:
            try:
                out = run_git(self.root, ["show", f"HEAD:{posix(rel)}"])
                if len(out) <= MAX_OUTPUT_TEXT and b"\0" not in out[:8000]:
                    text = out.decode("utf-8", errors="replace")
            except Exception:
                text = None
        self._head_cache[rel] = text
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


def _claim_limitations(kind: str, evidence: dict[str, object]) -> str:
    ev_kind = str(evidence.get("kind", ""))
    if kind == "test_passes":
        if evidence.get("report_source") == "exit_code_only":
            return "Command produced exit code only without structured test case evidence."
        return "Verifies test results reported by the executed test runner; cannot prove total business-logic completeness."
    if ev_kind == "syntax-aware":
        return "Verified using lexical tokenizer + syntax-aware extraction; full semantic typechecking is not performed."
    if ev_kind == "line-pattern":
        return "Verified using text-pattern extraction rather than an AST or compiler."
    if ev_kind == "ast":
        return "Verified via Python standard-library AST parsing; dynamic runtime behavior is not executed."
    return "Deterministic inspection of repository diff, manifests, or configuration state."


def _result(
    claim: ClaimSpec,
    status: str,
    reason: str,
    evidence: dict[str, object],
) -> ClaimResult:
    ev_kind = str(evidence.get("kind", "repository"))
    if status == "verified":
        state = "VERIFIED"
        remediation = ""
    elif status == "refuted":
        state = "FAILED"
        remediation = f"Resolve refuted claim '{claim.id}' ({claim.kind}): {reason}"
    else:
        if ev_kind in {"unsupported", "none"} or "unsupported" in reason.lower() or "no symbol extractor" in reason.lower():
            state = "UNVERIFIABLE"
        elif not claim.required and ("not permitted" in reason.lower() or "not applicable" in reason.lower()):
            state = "INCONCLUSIVE"
        else:
            state = "INCONCLUSIVE"
        remediation = f"Supply verifiable evidence for claim '{claim.id}': {reason}"
    return ClaimResult(
        id=claim.id,
        kind=claim.kind,
        statement=claim.statement,
        required=claim.required,
        status=status,
        reason=reason,
        evidence=evidence,
        state=state,
        evidence_source=ev_kind or "repository",
        confidence_limitations=_claim_limitations(claim.kind, evidence),
        remediation=remediation,
    )


def _check_symbol_defined(claim: ClaimSpec, reader: _EngineReader) -> ClaimResult:
    path = claim.path or ""
    symbol = claim.symbol or ""
    text = reader.read(path)
    if text is None:
        return _result(
            claim,
            "refuted",
            "file is missing, binary, oversized or outside the repository",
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
    from . import lang_parsers

    lang = lang_parsers.detect_language(path)
    if lang not in {"unknown", "python"}:
        syn = lang_parsers.analyze_syntax(path, text)
        sym_names = {s.name: s.line for s in syn.symbols}
        found = symbol in sym_names
        return _result(
            claim,
            "verified" if found else "refuted",
            f"symbol '{symbol}' {'found' if found else 'not found'} via {syn.language} syntax-aware extractor",
            {
                "kind": "syntax-aware",
                "path": path,
                "symbol": symbol,
                "found": found,
                "line": sym_names.get(symbol),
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


def _check_symbol_removed(claim: ClaimSpec, reader: _EngineReader) -> ClaimResult:
    path = claim.path or ""
    symbol = claim.symbol or ""
    ext = suffix(path)
    current = reader.read(path)
    old = reader.read_head(path)
    if ext in {".py", ".pyi"}:
        still_present = False
        if current is not None:
            parsed = astpy.parse_source(current)
            if parsed.tree is None:
                return _result(
                    claim,
                    "refuted",
                    "current Python file failed to parse",
                    {"kind": "ast", "path": path, "symbol": symbol},
                )
            still_present = symbol in astpy.defined_symbols(parsed.tree)
        was_present = False
        if old is not None:
            parsed_old = astpy.parse_source(old)
            if parsed_old.tree is not None:
                was_present = symbol in astpy.defined_symbols(parsed_old.tree)
        if still_present:
            return _result(
                claim,
                "refuted",
                f"symbol '{symbol}' is still defined in '{path}'",
                {"kind": "ast", "path": path, "symbol": symbol, "still_present": True},
            )
        if not was_present and current is None:
            return _result(
                claim,
                "unverified",
                f"cannot confirm prior existence of '{symbol}' in '{path}'",
                {"kind": "ast", "path": path, "symbol": symbol, "was_present": False},
            )
        return _result(
            claim,
            "verified",
            f"symbol '{symbol}' is absent from '{path}'",
            {"kind": "ast", "path": path, "symbol": symbol, "was_present": was_present},
        )
    if supports_symbol_extraction(path):
        still_present = current is not None and symbol in defined_symbols_in_text(path, current)
        return _result(
            claim,
            "refuted" if still_present else "verified",
            f"symbol '{symbol}' {'still found' if still_present else 'absent'} by line-pattern extractor",
            {"kind": "line-pattern", "path": path, "symbol": symbol, "still_present": still_present},
        )
    return _result(
        claim,
        "unverified",
        f"no symbol extractor is available for '{ext or 'extensionless'}' files",
        {"kind": "unsupported", "path": path, "symbol": symbol},
    )


def _check_signature_or_api(claim: ClaimSpec, reader: _EngineReader) -> ClaimResult:
    path = claim.path or ""
    from . import lang_parsers

    ext = suffix(path)
    lang = lang_parsers.detect_language(path)
    if ext not in {".py", ".pyi"}:
        if lang not in {"unknown", "python"}:
            old_text = reader.read_head(path)
            new_text = reader.read(path)
            if old_text is None or new_text is None:
                return _result(
                    claim,
                    "unverified",
                    "both HEAD and working-tree versions are needed for syntax-aware API comparison",
                    {"kind": "syntax-aware", "path": path},
                )
            old_syn = lang_parsers.analyze_syntax(path, old_text)
            new_syn = lang_parsers.analyze_syntax(path, new_text)
            diff = lang_parsers.compare_syntax_apis(old_syn, new_syn)
            if claim.kind == "signature_changed":
                target = claim.symbol or ""
                old_map = {str(item["name"]): item for item in old_syn.api_signatures}
                new_map = {str(item["name"]): item for item in new_syn.api_signatures}
                if target not in new_map:
                    return _result(
                        claim,
                        "refuted",
                        f"function '{target}' is missing in current '{path}'",
                        {"kind": "syntax-aware", "path": path, "symbol": target},
                    )
                changed = target not in old_map or old_map[target].get("signature") != new_map[target].get("signature")
                return _result(
                    claim,
                    "verified" if changed else "refuted",
                    f"{new_syn.language} symbol '{target}' signature {'changed' if changed else 'did not change'}",
                    {"kind": "syntax-aware", "path": path, "symbol": target, "changed": changed},
                )
            breaking = list(diff["removed"]) + list(diff["signature_changed"])  # type: ignore[arg-type]
            return _result(
                claim,
                "verified" if bool(diff["compatible"]) else "refuted",
                f"public {new_syn.language} API preserved (syntax-aware)"
                if bool(diff["compatible"])
                else f"breaking syntax API changes: {', '.join(str(x) for x in breaking[:4])}",
                {"kind": "syntax-aware", "path": path, **diff},
            )
        return _result(
            claim,
            "unverified",
            f"AST/syntax API analysis is unavailable for '{ext or 'extensionless'}'",
            {"kind": "unsupported", "path": path},
        )
    old_text = reader.read_head(path)
    new_text = reader.read(path)
    if old_text is None or new_text is None:
        return _result(
            claim,
            "unverified",
            "both HEAD and working-tree versions of the Python file are needed for API comparison",
            {"kind": "ast", "path": path},
        )
    old_parsed = astpy.parse_source(old_text)
    new_parsed = astpy.parse_source(new_text)
    if old_parsed.tree is None or new_parsed.tree is None:
        return _result(
            claim,
            "refuted",
            "Python source failed to parse for signature/API comparison",
            {"kind": "ast", "path": path},
        )

    if claim.kind == "signature_changed":
        target = claim.symbol or ""
        old_sigs = astpy.function_signatures(old_parsed.tree)
        new_sigs = astpy.function_signatures(new_parsed.tree)
        if target not in new_sigs:
            return _result(
                claim,
                "refuted",
                f"function '{target}' is missing in current '{path}'",
                {"kind": "ast", "path": path, "symbol": target},
            )
        if target not in old_sigs:
            return _result(
                claim,
                "verified",
                f"function '{target}' was added with signature in '{path}'",
                {"kind": "ast", "path": path, "symbol": target, "changed": True},
            )
        changed = old_sigs[target].normalized() != new_sigs[target].normalized()
        return _result(
            claim,
            "verified" if changed else "refuted",
            f"function '{target}' signature {'changed' if changed else 'did not change'}",
            {"kind": "ast", "path": path, "symbol": target, "changed": changed},
        )

    breaking = astpy.check_python_api_compatibility(old_parsed.tree, new_parsed.tree)
    return _result(
        claim,
        "verified" if not breaking else "refuted",
        "public Python API preserved" if not breaking else "; ".join(breaking[:3]),
        {"kind": "ast", "path": path, "breaking_changes": breaking},
    )


def _check_dependency_changed(claim: ClaimSpec, reader: _EngineReader, report: "Report") -> ClaimResult:
    path = claim.path or ""
    pkg = (claim.package or "").lower()
    change = next((item for item in report.changes.files if item.path == path), None)
    if change is None:
        return _result(
            claim,
            "refuted",
            f"manifest '{path}' did not change",
            {"kind": "dependency", "path": path, "package": pkg, "matched": False},
        )
    pat = re.compile(rf"(?<![\w.-]){re.escape(pkg)}(?![\w.-])", re.IGNORECASE)
    hit_added = any(pat.search(line.text) for line in change.added)
    hit_removed = any(pat.search(line.text) for line in change.removed)
    matched = hit_added or hit_removed
    return _result(
        claim,
        "verified" if matched else "refuted",
        f"dependency '{claim.package}' {'changed' if matched else 'not touched'} in '{path}' diff",
        {
            "kind": "dependency",
            "path": path,
            "package": claim.package,
            "added_hit": hit_added,
            "removed_hit": hit_removed,
        },
    )


def _lookup_dotted(obj: object, dotted_key: str) -> tuple[bool, object]:
    cur = obj
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _check_config_changed(claim: ClaimSpec, reader: _EngineReader) -> ClaimResult:
    path = claim.path or ""
    key = claim.config_key or ""
    ext = suffix(path)
    if ext not in {".toml", ".json"}:
        return _result(
            claim,
            "unverified",
            f"structural config comparison supports .toml and .json only (got '{ext or 'none'}')",
            {"kind": "unsupported", "path": path, "key": key},
        )
    cur_text = reader.read(path)
    old_text = reader.read_head(path)
    if cur_text is None:
        return _result(
            claim,
            "refuted",
            f"config file '{path}' is missing or unreadable",
            {"kind": "config", "path": path, "key": key},
        )
    loader = tomllib.loads if ext == ".toml" else json.loads
    try:
        cur_data = loader(cur_text)
        old_data = loader(old_text) if old_text is not None else {}
    except Exception as exc:
        return _result(
            claim,
            "refuted",
            f"config file '{path}' failed to parse ({type(exc).__name__})",
            {"kind": "config", "path": path, "key": key},
        )
    found_new, val_new = _lookup_dotted(cur_data, key)
    found_old, val_old = _lookup_dotted(old_data, key)
    changed = (found_new != found_old) or (found_new and val_new != val_old)
    return _result(
        claim,
        "verified" if changed else "refuted",
        f"config key '{key}' {'changed' if changed else 'did not change'} in '{path}'",
        {"kind": "config", "path": path, "key": key, "changed": changed, "present": found_new},
    )


def _check_test_passes(
    claim: ClaimSpec,
    root: Path,
    run_checks: bool,
    *,
    policy: "TrustedPolicy | None" = None,
    require_sandbox: bool = False,
) -> ClaimResult:
    command = list(claim.command)
    base_evidence: dict[str, object] = {
        "kind": "command",
        "command": command,
        "timeout_seconds": claim.timeout,
        "executed": False,
        "report_source": "none",
    }
    if not run_checks:
        return _result(
            claim,
            "unverified",
            "command execution not permitted; re-run with --run-checks to execute contract checks",
            base_evidence,
        )
    if policy is not None and policy.active and not policy.allow_execution:
        return _result(
            claim,
            "unverified",
            "execution blocked by trusted policy (allow_execution = false)",
            base_evidence,
        )

    exec_policy = ExecutionPolicy(
        allow_execution=True,
        require_sandbox=require_sandbox or bool(policy and policy.active and policy.require_sandbox),
        timeout_seconds=claim.timeout,
        allowed_command_prefixes=policy.allowed_commands if (policy and policy.active) else (),
    )

    try:
        evidence = run_and_collect_test_evidence(
            command,
            root,
            exec_policy,
            report_path=claim.report_path,
            report_format=claim.report_format,
        )
    except ExecutionSecurityError as exc:
        msg = clean_inline(exc)
        return _result(claim, "unverified", msg, base_evidence)
    except FileNotFoundError as exc:
        return _result(
            claim,
            "unverified",
            f"command could not be started ({type(exc).__name__})",
            {**base_evidence, "exit_code": None, "timed_out": False},
        )
    except (PermissionError, OSError) as exc:
        return _result(
            claim,
            "unverified",
            f"command could not be started ({type(exc).__name__})",
            {**base_evidence, "exit_code": None, "timed_out": False},
        )

    if evidence.get("timed_out"):
        return _result(
            claim,
            "refuted",
            f"command timed out after {claim.timeout}s",
            evidence,
        )

    exit_code = evidence.get("exit_code")
    if evidence.get("malformed_report"):
        return _result(claim, "refuted", str(evidence["malformed_report"]), evidence)
    if evidence.get("stale_report"):
        return _result(
            claim,
            "refuted",
            f"test report '{claim.report_path}' was not updated by command execution (stale report)",
            evidence,
        )
    if evidence.get("contradictory"):
        reason_msg = (
            "test report has contradictory or fabricated counts / conflicting test outcomes"
            if evidence.get("count_mismatch")
            else "test execution returned exit 0 despite recorded failing/error tests"
        )
        return _result(
            claim,
            "refuted",
            reason_msg,
            evidence,
        )
    if exit_code != 0:
        return _result(
            claim,
            "refuted",
            f"command exited with status {exit_code}",
            evidence,
        )

    need_structured = claim.require_structured or bool(policy and policy.active and policy.require_structured_tests)
    if need_structured and evidence.get("report_source") == "exit_code_only":
        return _result(
            claim,
            "unverified",
            "structured test report required, but command produced exit code only",
            evidence,
        )

    if evidence.get("empty_suite") and not claim.allow_empty:
        return _result(
            claim,
            "refuted",
            "command ran 0 tests (empty test suite rejected)",
            evidence,
        )

    min_req = claim.min_tests
    if policy and policy.active and policy.min_tests is not None:
        min_req = max(min_req or 0, policy.min_tests)
    executed_count = evidence.get("tests_executed")
    if min_req is not None:
        if not isinstance(executed_count, int):
            return _result(
                claim,
                "unverified",
                f"minimum {min_req} executed test(s) required, but test count could not be determined",
                evidence,
            )
        if executed_count < min_req:
            return _result(
                claim,
                "refuted",
                f"executed {executed_count} test(s), fewer than required minimum {min_req}",
                evidence,
            )

    if claim.test_name:
        cases = evidence.get("test_cases") or []
        matching = [
            c for c in cases  # type: ignore[union-attr]
            if isinstance(c, dict) and claim.test_name in str(c.get("name", ""))
        ]
        if not cases:
            return _result(
                claim,
                "unverified",
                f"test '{claim.test_name}' requires structured case names (e.g. JUnit XML / TAP)",
                evidence,
            )
        if not matching or any(c.get("status") != "passed" for c in matching):
            return _result(
                claim,
                "refuted",
                f"declared test '{claim.test_name}' did not pass in structured report",
                evidence,
            )

    summary_suffix = (
        f" ({executed_count} test(s) executed)"
        if isinstance(executed_count, int)
        else ""
    )
    return _result(
        claim,
        "verified",
        f"command exited with status 0{summary_suffix}",
        evidence,
    )


def verify_contract(
    root: Path,
    contract: Contract,
    report: "Report",
    *,
    run_checks: bool = False,
    policy: "TrustedPolicy | None" = None,
    require_sandbox: bool = False,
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
        elif claim.kind == "file_removed":
            removed = sorted(
                change.old_path or change.path
                for change in report.changes.files
                if (change.is_deleted or (change.status == "renamed" and change.old_path))
                and _glob_match(change.old_path or change.path, claim.path)
            )
            results.append(
                _result(
                    claim,
                    "verified" if removed else "refuted",
                    f"{len(removed)} removed path(s) match '{claim.path}'",
                    {"kind": "change-set", "path": claim.path, "removed": removed},
                )
            )
        elif claim.kind == "file_unchanged":
            modified = sorted(path for path in touched if _glob_match(path, claim.path))
            results.append(
                _result(
                    claim,
                    "verified" if not modified else "refuted",
                    f"paths matching '{claim.path}' unchanged"
                    if not modified
                    else f"{len(modified)} unexpected change(s) match '{claim.path}'",
                    {"kind": "change-set", "path": claim.path, "modified": modified},
                )
            )
        elif claim.kind == "scope_respected":
            allowed = claim.allowed_paths
            forbidden = claim.forbidden_paths
            violations = []
            for path in sorted(touched):
                if forbidden and any(fnmatch.fnmatch(path, pat) for pat in forbidden):
                    violations.append(f"forbidden:{path}")
                elif allowed and not any(fnmatch.fnmatch(path, pat) for pat in allowed):
                    violations.append(f"out_of_scope:{path}")
            results.append(
                _result(
                    claim,
                    "verified" if not violations else "refuted",
                    "all changed paths respect declared scope"
                    if not violations
                    else f"{len(violations)} out-of-scope change(s) ({violations[0]})",
                    {"kind": "scope", "violations": violations},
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
        elif claim.kind == "content_changed":
            path = claim.path or ""
            pat_str = claim.pattern or ""
            change = next((item for item in report.changes.files if item.path == path), None)
            if change is None or change.is_deleted:
                results.append(
                    _result(
                        claim,
                        "refuted",
                        f"file '{path}' has no non-deleted diff changes",
                        {"kind": "content", "path": path, "matched": False},
                    )
                )
            else:
                try:
                    compiled = re.compile(pat_str)
                    matched = any(compiled.search(line.text) for line in change.added)
                except re.error:
                    matched = any(pat_str in line.text for line in change.added)
                results.append(
                    _result(
                        claim,
                        "verified" if matched else "refuted",
                        f"added lines in '{path}' {'match' if matched else 'do not match'} expected pattern",
                        {"kind": "content", "path": path, "matched": matched},
                    )
                )
        elif claim.kind == "symbol_defined":
            results.append(_check_symbol_defined(claim, reader))
        elif claim.kind == "symbol_removed":
            results.append(_check_symbol_removed(claim, reader))
        elif claim.kind in {"signature_changed", "api_compatible"}:
            results.append(_check_signature_or_api(claim, reader))
        elif claim.kind == "dependency_changed":
            results.append(_check_dependency_changed(claim, reader, report))
        elif claim.kind == "config_changed":
            results.append(_check_config_changed(claim, reader))
        elif claim.kind == "test_passes":
            results.append(
                _check_test_passes(
                    claim,
                    root,
                    run_checks,
                    policy=policy,
                    require_sandbox=require_sandbox,
                )
            )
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
    from .render import _md_table_code, _md_text

    label = result.verdict.upper()
    lines = [
        "# ctxproof agent verification",
        "",
        f"**Verdict:** `{label}` \u00b7 **Contract:** {_md_table_code(result.contract_id)} "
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
            f"| {_md_table_code(claim.id)} | {_md_text(claim.kind)} "
            f"| {'yes' if claim.required else 'no'} | {_md_table_code(claim.status)} "
            f"| {_md_text(claim.reason)} |"
        )
    lines.append("")
    lines.append("## Claim statements")
    lines.append("")
    for claim in result.claims:
        lines.append(f"- {_md_table_code(claim.id)}: {_md_text(claim.statement)}")
    lines.append("")
    counts = result.counts
    lines.append(
        f"_{counts['verified']} verified \u00b7 {counts['refuted']} refuted "
        f"\u00b7 {counts['unverified']} unverified._"
    )
    return "\n".join(lines).rstrip() + "\n"


def render_agent_json(result: VerificationResult) -> str:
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
