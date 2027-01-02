"""Hardened read-only MCP (Model Context Protocol) server over stdio.

Implements the newline-delimited JSON-RPC transport used by MCP stdio clients
for protocol versions 2024-11-05, 2025-03-26 and 2025-06-18. Enforces request
size limits, JSON nesting limits, argument length validation, cancellation
tracking, secret redaction, and optional trusted operator policies.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import IO, Any

from . import __version__
from .agent import (
    AGENT_SCHEMA_VERSION,
    ContractError,
    VerificationResult,
    load_contract,
    render_agent,
    verify_contract,
)
from .budgets import DEFAULT_BUDGET, ResourceLimitError, parse_json_bounded
from .catalog import RULES, rules_in_display_order
from .config import Config, ConfigError
from .context_rot import detect_context_rot, render_context_rot
from .depgraph import analyze_impact, render_impact_text
from .evidence import (
    EvidenceError,
    load_manifest,
    normalize_manifest_path,
    verify_manifest,
)
from .execsec import (
    ExecutionPolicy,
    detect_sandbox_backends,
    redact_secrets,
    secret_values_from_env,
)
from .gitio import GitError, collect_changes, list_repo_files
from .instructions import render_instructions_report, validate_instructions
from .languages import capability_matrix
from .nl_claims import NLClaimError, render_nl_result, verify_natural_language_claims
from .paths import repo_path
from .policy import (
    PolicyError,
    PolicyEvaluation,
    TrustedPolicy,
    enforce_config_ceiling,
    ensure_policy_outside_repo,
    evaluate_policy,
    load_policy,
)
from .render import _md_text, render
from .scanner import scan
from .signing import SigningError
from .symbol_map import build_symbol_map, query_symbol_map, render_symbol_map
from .textsafe import clean_inline
from .token_opt import (
    DEFAULT_TOKENIZER,
    TOKENIZER_CHOICES,
    optimize_context,
    render_optimized_context,
)

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
NOT_INITIALIZED = -32002

MAX_MCP_MESSAGE_BYTES = DEFAULT_BUDGET.max_mcp_message_bytes
_MAX_BASE_LEN = 256
_MAX_RULE_LEN = 32
_MAX_PATH_LEN = 512
_MAX_SYMBOL_LEN = 256
_MAX_NL_TEXT_LEN = 32_768

_INSTRUCTIONS = (
    "ctxproof is an offline, read-only verification layer for code changes. "
    "Use ctxproof_check to verify the current change, ctxproof_optimize_context to pack "
    "token-bounded high-signal context, ctxproof_symbol_map to inspect repository symbols, "
    "ctxproof_context_rot and ctxproof_validate_instructions to catch stale docs/instructions, "
    "ctxproof_verify_contract and ctxproof_verify_nl_claims to passively verify claims, "
    "ctxproof_list_rules and ctxproof_explain_rule to understand rules, ctxproof_impact to see "
    "affected dependents, ctxproof_evidence_status to inspect an evidence manifest, "
    "ctxproof_sandbox_status to inspect execution sandbox capabilities, and "
    "ctxproof_policy_status to inspect external trusted policy compliance. "
    "All tools are read-only and never execute repository code or modify files."
)

_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "ctxproof_check",
        "description": (
            "Run ctxproof's deterministic change verification on the repository and "
            "return the report (default JSON). Read-only; never executes repository code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base": {
                    "type": "string",
                    "description": "Git ref to diff against from the merge-base (optional).",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Check only staged changes (optional; cannot be combined with base).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Verify change",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_list_rules",
        "description": "List every ctxproof rule with severity, category, confidence and summary.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "title": "List rules",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_explain_rule",
        "description": "Explain one rule: severity, category, confidence, summary and fix guidance.",
        "inputSchema": {
            "type": "object",
            "properties": {"rule_id": {"type": "string", "description": "Rule ID such as SP001."}},
            "required": ["rule_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Explain rule",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_impact",
        "description": (
            "Report direct and transitive dependents, related tests and related docs for "
            "the current change (or staged changes / a base ref). Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base": {"type": "string", "description": "Git ref to diff against (optional)."},
                "staged": {"type": "boolean", "description": "Use staged changes only."},
                "format": {
                    "type": "string",
                    "enum": ["json", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Change impact",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_evidence_status",
        "description": (
            "Verify the integrity, optional signature authenticity, freshness, and state binding "
            "of a ctxproof evidence manifest (default .ctxproof/evidence.json). Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Repository-relative manifest path (default .ctxproof/evidence.json).",
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Evidence status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_languages",
        "description": "Return the language capability matrix: what analysis level ctxproof provides per language.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "title": "Language support",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_verify_contract",
        "description": (
            "Passively verify a ctxproof contract against the repository and change set "
            "(run_checks is always disabled; never executes commands). Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract": {
                    "type": "string",
                    "description": "Repository-relative contract path (default: .ctxproof-contract.toml).",
                },
                "base": {
                    "type": "string",
                    "description": "Git ref to diff against from the merge-base (optional).",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Verify only staged changes (optional; cannot be combined with base).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Verify contract",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_sandbox_status",
        "description": (
            "Report available OS execution sandbox backends and default non-executing "
            "ExecutionPolicy status. Read-only."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "title": "Sandbox status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_policy_status",
        "description": (
            "Evaluate an external trusted operator policy (outside the repository) or the "
            "active server policy against repository configuration ceilings. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy": {
                    "type": "string",
                    "description": (
                        "Optional path to an external trusted policy TOML file outside the repository."
                    ),
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Policy status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_symbol_map",
        "description": (
            "Query the cached multi-language repository symbol index (definitions, signatures, "
            "imports, reverse dependents). Read-only; obeys resource budgets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {
                    "type": "string",
                    "description": "Filter by exact symbol, substring, or glob pattern (optional).",
                },
                "path": {
                    "type": "string",
                    "description": "Filter by repository-relative file path, prefix, or glob (optional).",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of symbol entries to return (1-1000, optional).",
                },
                "max_tokens": {
                    "type": "integer",
                    "description": "Token cap on returned symbol entries (1-500000, optional).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Repository symbol map",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_optimize_context",
        "description": (
            "Pack high-signal findings, changed diff hunks, affected symbol signatures, "
            "and impact metadata within a strict deterministic token budget. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base": {
                    "type": "string",
                    "description": "Git ref to diff against from merge-base (optional).",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Inspect staged changes only (optional; cannot combine with base).",
                },
                "budget": {
                    "type": "integer",
                    "description": "Deterministic token budget (64-500000, default: 4000).",
                },
                "include_bodies": {
                    "type": "boolean",
                    "description": "Include symbol bodies when room permits (default: false).",
                },
                "tokenizer": {
                    "type": "string",
                    "enum": list(TOKENIZER_CHOICES),
                    "description": (
                        "Token counting mode: chars-per-4 (default heuristic), code-aware, auto, "
                        "or optional tiktoken encoding (o200k_base, cl100k_base, p50k_base)."
                    ),
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Optimize context",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_context_rot",
        "description": (
            "Detect stale file paths, removed symbols, signature mismatches, script/version drift, "
            "and contradictory directives in docs and agent instructions. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "boolean",
                    "description": "Scan the entire repository instead of diff scope only (default: false).",
                },
                "base": {
                    "type": "string",
                    "description": "Git ref to diff against when repo is false (optional).",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Inspect staged changes when repo is false (optional).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Detect context rot",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_validate_instructions",
        "description": (
            "Discover and validate AI coding agent instruction files (CLAUDE.md, AGENTS.md, "
            "GEMINI.md, .cursor/rules, copilot instructions) for secrets, bypasses, stale paths, and conflicts. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_tokens_warning": {
                    "type": "integer",
                    "description": "Per-file token budget warning threshold (1-500000, default: 3000).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text"],
                    "description": "Output format (default: json).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Validate agent instructions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ctxproof_verify_nl_claims",
        "description": (
            "Extract and passively verify structured claims from natural-language task summaries "
            "or PR text without network calls or code execution. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Natural-language task summary or PR claims to verify (required).",
                },
                "base": {
                    "type": "string",
                    "description": "Git ref to diff against (optional).",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Verify staged changes only (optional).",
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "text", "toml"],
                    "description": "Output format (default: json).",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Verify natural-language claims",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
)


class _InvalidParams(Exception):
    pass


def _error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": clean_inline(message)},
    }


def _tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _validate_arguments(arguments: Any, allowed: set[str]) -> dict[str, Any]:
    if arguments is None:
        return {}
    if not isinstance(arguments, dict):
        raise _InvalidParams("arguments must be an object")
    unknown = sorted(set(arguments) - allowed)
    if unknown:
        raise _InvalidParams(f"unknown argument(s): {', '.join(unknown)}")
    return arguments


def _validate_bounded_str(value: Any, *, field: str, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _InvalidParams(f"{field} must be a non-empty string")
    if "\0" in value or "\n" in value or "\r" in value:
        raise _InvalidParams(f"{field} contains forbidden control characters")
    if len(value) > max_len:
        raise _InvalidParams(f"{field} exceeds maximum length ({max_len} chars)")
    return value.strip()


def _parse_diff_scope(args: dict[str, Any]) -> tuple[str | None, bool]:
    base = args.get("base")
    staged = args.get("staged", False)
    if base is not None:
        base = _validate_bounded_str(base, field="base", max_len=_MAX_BASE_LEN)
    if not isinstance(staged, bool):
        raise _InvalidParams("staged must be a boolean")
    if base is not None and staged:
        raise _InvalidParams("base and staged cannot be combined")
    return base, staged


def _resolve_contract_in_repo(root: Path, rel: str) -> Path:
    candidate = repo_path(root, rel)
    if candidate is None:
        raise ContractError(f"contract path must be relative and inside the repository: {rel}")
    return candidate


def _resolve_external_policy_path(root: Path, raw_policy: str) -> Path:
    if raw_policy.startswith(("//", "\\\\", "\\")):
        raise PolicyError("policy path must not be a network or UNC path")
    candidate = Path(raw_policy).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    abs_pol = os.path.abspath(candidate)
    for base_root in (os.path.abspath(root), os.path.realpath(root)):
        try:
            if os.path.commonpath([base_root, abs_pol]) == base_root:
                raise PolicyError(
                    "external --policy file must live outside the inspected repository root "
                    "(repository-local files are untrusted input)"
                )
        except ValueError:
            pass
    ensure_policy_outside_repo(candidate, root)
    return candidate


def _render_contract_output(
    result: VerificationResult,
    fmt: str,
    pol_eval: PolicyEvaluation | None,
) -> str:
    if fmt == "json":
        payload: dict[str, object] = {
            "tool": "ctxproof",
            "version": __version__,
            "schema": AGENT_SCHEMA_VERSION,
            "result": result.to_dict(),
        }
        if pol_eval is not None:
            payload["policy"] = pol_eval.to_dict()
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    text = render_agent(result, fmt)
    if pol_eval is not None:
        status_label = "PASS" if pol_eval.passed else "FAIL"
        if fmt == "markdown":
            extra = [
                "",
                "## Policy",
                "",
                f"**Policy:** `{status_label}` \u00b7 **State:** `{result.effective_state}`",
            ]
            if pol_eval.violations:
                extra.append("")
                for viol in pol_eval.violations:
                    extra.append(f"- `{clean_inline(viol.code)}`: {_md_text(viol.message)}")
            text = text.rstrip() + "\n" + "\n".join(extra) + "\n"
        else:
            extra = [
                f"  State      {result.effective_state}",
                f"  Policy     {status_label}",
            ]
            for viol in pol_eval.violations:
                extra.append(f"    - [{clean_inline(viol.code)}] {clean_inline(viol.message)}")
            text = text.rstrip() + "\n" + "\n".join(extra) + "\n"
    return text


class McpServer:
    """Protocol handler decoupled from stdio for in-process testing."""

    def __init__(
        self,
        root: Path,
        config: Config | None = None,
        policy: TrustedPolicy | None = None,
        trust_store: dict[str, object] | None = None,
    ) -> None:
        self.root = root
        self.config = config or Config()
        self.policy = policy
        self.trust_store = trust_store
        self.initialized = False
        self.cancelled_ids: set[Any] = set()
        self._env_secrets = secret_values_from_env()

    def _safe_error_text(self, message: object) -> str:
        return redact_secrets(clean_inline(message), extra_secrets=self._env_secrets)

    # -- dispatch ---------------------------------------------------------

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        if isinstance(message, list):
            return _error_response(None, INVALID_REQUEST, "batch requests are not supported")
        if not isinstance(message, dict):
            return _error_response(None, INVALID_REQUEST, "request must be a JSON object")
        if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return _error_response(
                message.get("id"), INVALID_REQUEST, "invalid JSON-RPC 2.0 request"
            )
        method = message["method"]
        if len(method) > 128:
            return _error_response(message.get("id"), INVALID_REQUEST, "method name too long")
        is_notification = "id" not in message
        request_id = message.get("id")
        if request_id is not None and not isinstance(request_id, (str, int)):
            return _error_response(None, INVALID_REQUEST, "request id must be string, integer, or null")

        if is_notification:
            if method == "notifications/cancelled" and isinstance(message.get("params"), dict):
                target_id = message["params"].get("requestId")
                if isinstance(target_id, (str, int)):
                    self.cancelled_ids.add(target_id)
            return None

        if request_id is not None and request_id in self.cancelled_ids:
            self.cancelled_ids.discard(request_id)
            return _error_response(request_id, -32800, "request cancelled")

        if method == "initialize":
            return self._initialize(request_id, message.get("params"))
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if not self.initialized:
            return _error_response(
                request_id,
                NOT_INITIALIZED,
                "server not initialized; send initialize first",
            )
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": list(_TOOL_DEFINITIONS)},
            }
        if method == "tools/call":
            return self._tools_call(request_id, message.get("params"))
        return _error_response(
            request_id,
            METHOD_NOT_FOUND,
            self._safe_error_text(f"method not found: {method}"),
        )

    def _initialize(self, request_id: Any, params: Any) -> dict[str, Any]:
        if params is not None and not isinstance(params, dict):
            return _error_response(request_id, INVALID_PARAMS, "params must be an object")
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else LATEST_PROTOCOL_VERSION
        )
        self.initialized = True
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ctxproof", "version": __version__},
                "instructions": _INSTRUCTIONS,
            },
        }

    def _tools_call(self, request_id: Any, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            return _error_response(request_id, INVALID_PARAMS, "params must be an object")
        name = params.get("name")
        if not isinstance(name, str):
            return _error_response(request_id, INVALID_PARAMS, "tool name must be a string")
        arguments = params.get("arguments")
        valid_names = {tool["name"] for tool in _TOOL_DEFINITIONS}
        if name not in valid_names:
            return _error_response(
                request_id,
                INVALID_PARAMS,
                self._safe_error_text(f"unknown tool: {name}"),
            )
        try:
            result = self._call_tool(name, arguments)
        except _InvalidParams as exc:
            return _error_response(request_id, INVALID_PARAMS, self._safe_error_text(exc))
        except Exception as exc:  # pragma: no cover - defensive boundary
            return _error_response(
                request_id, INTERNAL_ERROR, f"internal error ({type(exc).__name__})"
            )
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    # -- tools ------------------------------------------------------------

    def _call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if name == "ctxproof_list_rules":
            _validate_arguments(arguments, set())
            payload = [
                {
                    "id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "category": rule.category,
                    "summary": rule.summary,
                    "fix": rule.fix,
                    "confidence": rule.confidence,
                }
                for rule in rules_in_display_order()
            ]
            return _tool_result(json.dumps(payload, indent=2, ensure_ascii=False))
        if name == "ctxproof_explain_rule":
            args = _validate_arguments(arguments, {"rule_id"})
            rule_id = _validate_bounded_str(args.get("rule_id"), field="rule_id", max_len=_MAX_RULE_LEN)
            rule = RULES.get(rule_id.upper())
            if rule is None:
                return _tool_result(
                    f"unknown rule '{self._safe_error_text(rule_id)}'; call ctxproof_list_rules for IDs",
                    is_error=True,
                )
            text = "\n".join(
                [
                    f"{rule.id}  {rule.title}",
                    f"Severity: {rule.severity}",
                    f"Category: {rule.category} ({rule.category_title})",
                    f"Confidence: {rule.confidence}",
                    f"Summary: {rule.summary}",
                    f"Fix: {rule.fix}",
                ]
            )
            return _tool_result(text)
        if name == "ctxproof_languages":
            _validate_arguments(arguments, set())
            return _tool_result(
                json.dumps(capability_matrix(), indent=2, ensure_ascii=False)
            )
        if name == "ctxproof_check":
            args = _validate_arguments(arguments, {"base", "staged", "format"})
            base, staged = _parse_diff_scope(args)
            fmt = args.get("format", "json")
            if fmt not in ("json", "markdown", "text"):
                raise _InvalidParams("format must be json, markdown or text")
            try:
                report = scan(
                    self.root,
                    self.config,
                    staged=staged,
                    base=base,
                    policy=self.policy,
                )
            except (GitError, ConfigError, PolicyError, ResourceLimitError) as exc:
                return _tool_result(
                    f"scan failed: {self._safe_error_text(exc)}", is_error=True
                )
            return _tool_result(render(report, fmt))
        if name == "ctxproof_impact":
            args = _validate_arguments(arguments, {"base", "staged", "format"})
            base, staged = _parse_diff_scope(args)
            fmt = args.get("format", "json")
            if fmt not in ("json", "text"):
                raise _InvalidParams("format must be json or text")
            try:
                changes = collect_changes(
                    self.root,
                    staged=staged,
                    base=base,
                    excludes=self.config.exclude,
                )
                changed = sorted(changes.paths())
                impact = analyze_impact(
                    self.root,
                    changed,
                    list_repo_files(self.root),
                    exclude=self.config.exclude,
                )
            except (GitError, ResourceLimitError) as exc:
                return _tool_result(
                    f"impact analysis failed: {self._safe_error_text(exc)}", is_error=True
                )
            text = (
                json.dumps(impact, indent=2, ensure_ascii=False) + "\n"
                if fmt == "json"
                else render_impact_text(impact)
            )
            return _tool_result(text)
        if name == "ctxproof_evidence_status":
            args = _validate_arguments(arguments, {"path"})
            rel = args.get("path", ".ctxproof/evidence.json")
            rel = _validate_bounded_str(rel, field="path", max_len=_MAX_PATH_LEN)
            try:
                manifest = load_manifest(self.root, rel)
                status = verify_manifest(
                    self.root,
                    manifest,
                    manifest_path=normalize_manifest_path(rel),
                    trust_store=self.trust_store,
                    require_signature=bool(self.policy and self.policy.require_signature),
                    expected_policy_digest=(
                        self.policy.policy_digest() if self.policy and self.policy.active else None
                    ),
                )
                if self.policy and self.policy.active:
                    pol_eval = evaluate_policy(self.policy, evidence_status=status)
                    status["policy"] = pol_eval.to_dict()
            except (EvidenceError, PolicyError, SigningError, GitError, ResourceLimitError) as exc:
                return _tool_result(
                    f"evidence check failed: {self._safe_error_text(exc)}", is_error=True
                )
            return _tool_result(json.dumps(status, indent=2, ensure_ascii=False) + "\n")
        if name == "ctxproof_verify_contract":
            return self._tool_verify_contract(arguments)
        if name == "ctxproof_sandbox_status":
            return self._tool_sandbox_status(arguments)
        if name == "ctxproof_policy_status":
            return self._tool_policy_status(arguments)
        if name == "ctxproof_symbol_map":
            return self._tool_symbol_map(arguments)
        if name == "ctxproof_optimize_context":
            return self._tool_optimize_context(arguments)
        if name == "ctxproof_context_rot":
            return self._tool_context_rot(arguments)
        if name == "ctxproof_validate_instructions":
            return self._tool_validate_instructions(arguments)
        if name == "ctxproof_verify_nl_claims":
            return self._tool_verify_nl_claims(arguments)
        raise _InvalidParams(f"unknown tool: {name}")  # pragma: no cover

    def _tool_verify_contract(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"contract", "base", "staged", "format"})
        contract_rel = _validate_bounded_str(
            args.get("contract", ".ctxproof-contract.toml"),
            field="contract",
            max_len=_MAX_PATH_LEN,
        )
        base, staged = _parse_diff_scope(args)
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text"):
            raise _InvalidParams("format must be json, markdown or text")
        try:
            contract_path = _resolve_contract_in_repo(self.root, contract_rel)
            contract = load_contract(contract_path)
            report = scan(
                self.root,
                self.config,
                staged=staged,
                base=base,
                policy=self.policy,
            )
            # Strictly passive: MCP tools never execute contract commands.
            result = verify_contract(
                self.root,
                contract,
                report,
                run_checks=False,
                policy=self.policy,
            )
            pol_eval: PolicyEvaluation | None = None
            if self.policy is not None and self.policy.active:
                _, config_violations = enforce_config_ceiling(self.config, self.policy)
                pol_eval = evaluate_policy(
                    self.policy,
                    config_violations=config_violations,
                    report=report,
                    verification=result,
                )
                if not pol_eval.passed:
                    result = replace(result, verification_state="POLICY_VIOLATION")
        except (ContractError, GitError, ConfigError, PolicyError, ResourceLimitError) as exc:
            return _tool_result(
                f"contract verification failed: {self._safe_error_text(exc)}",
                is_error=True,
            )
        return _tool_result(_render_contract_output(result, fmt, pol_eval))

    def _tool_sandbox_status(self, arguments: Any) -> dict[str, Any]:
        _validate_arguments(arguments, set())
        backends = detect_sandbox_backends()
        default_policy = ExecutionPolicy(allow_execution=False)
        isolated_backends = sorted(
            backend_name
            for backend_name, cap in backends.items()
            if cap.available and cap.isolated
        )
        payload = {
            "sandbox_backends": {
                backend_name: cap.to_dict() for backend_name, cap in backends.items()
            },
            "isolated_available": bool(isolated_backends),
            "isolated_backends": isolated_backends,
            "default_execution_policy": {
                "allow_execution": default_policy.allow_execution,
                "require_sandbox": default_policy.require_sandbox,
                "preferred_sandbox": default_policy.preferred_sandbox,
                "timeout_seconds": default_policy.timeout_seconds,
                "max_output_bytes": default_policy.max_output_bytes,
                "allowed_command_prefixes": [
                    list(prefix) for prefix in default_policy.allowed_command_prefixes
                ],
                "env_allowlist": sorted(default_policy.env_allowlist),
                "allow_network_in_sandbox": default_policy.allow_network_in_sandbox,
            },
            "mcp_execution_permitted": False,
        }
        return _tool_result(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    def _tool_policy_status(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"policy"})
        raw_policy = args.get("policy")
        policy_str: str | None = None
        if raw_policy is not None:
            policy_str = _validate_bounded_str(raw_policy, field="policy", max_len=_MAX_PATH_LEN)
        try:
            if policy_str is not None:
                policy_path = _resolve_external_policy_path(self.root, policy_str)
                pol: TrustedPolicy | None = load_policy(
                    policy_path,
                    repo_root=self.root,
                    trust_store=self.trust_store,
                )
            else:
                pol = self.policy
                if pol is not None and pol.source_path is not None:
                    ensure_policy_outside_repo(pol.source_path, self.root)

            if pol is None or not pol.active:
                payload = {
                    "active": False,
                    "policy_id": None,
                    "policy_digest": None,
                    "compliant": True,
                    "violations": [],
                }
                return _tool_result(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

            _, violations = enforce_config_ceiling(self.config, pol)
            payload = {
                "active": True,
                "policy_id": pol.id,
                "policy_digest": pol.policy_digest(),
                "compliant": not violations,
                "violations": [v.to_dict() for v in violations],
            }
            return _tool_result(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        except (PolicyError, ConfigError, SigningError, ResourceLimitError) as exc:
            return _tool_result(
                f"policy check failed: {self._safe_error_text(exc)}",
                is_error=True,
            )

    def _validate_int_range(self, value: Any, *, field: str, min_val: int, max_val: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not (min_val <= value <= max_val):
            raise _InvalidParams(f"{field} must be an integer between {min_val} and {max_val}")
        return value

    def _tool_symbol_map(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"symbol", "path", "limit", "max_tokens", "format"})
        symbol = (
            _validate_bounded_str(args["symbol"], field="symbol", max_len=_MAX_SYMBOL_LEN)
            if args.get("symbol") is not None
            else None
        )
        rel_path = (
            _validate_bounded_str(args["path"], field="path", max_len=_MAX_PATH_LEN)
            if args.get("path") is not None
            else None
        )
        limit = (
            self._validate_int_range(args["limit"], field="limit", min_val=1, max_val=1000)
            if args.get("limit") is not None
            else None
        )
        max_tokens = (
            self._validate_int_range(args["max_tokens"], field="max_tokens", min_val=1, max_val=500_000)
            if args.get("max_tokens") is not None
            else None
        )
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text"):
            raise _InvalidParams("format must be json, markdown or text")
        try:
            sym_map = build_symbol_map(self.root, config=self.config)
            payload = query_symbol_map(sym_map, symbol=symbol, path=rel_path, limit=limit, max_tokens=max_tokens)
            return _tool_result(render_symbol_map(payload, fmt))
        except (GitError, ConfigError, ResourceLimitError, ValueError) as exc:
            return _tool_result(f"symbol map failed: {self._safe_error_text(exc)}", is_error=True)

    def _tool_optimize_context(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(
            arguments,
            {"base", "staged", "budget", "include_bodies", "tokenizer", "format"},
        )
        base, staged = _parse_diff_scope(args)
        budget_tokens = self._validate_int_range(
            args.get("budget", 4000), field="budget", min_val=64, max_val=500_000
        )
        include_bodies = args.get("include_bodies", False)
        if not isinstance(include_bodies, bool):
            raise _InvalidParams("include_bodies must be a boolean")
        tokenizer = args.get("tokenizer", DEFAULT_TOKENIZER)
        if not isinstance(tokenizer, str) or tokenizer not in TOKENIZER_CHOICES:
            raise _InvalidParams(f"tokenizer must be one of {', '.join(TOKENIZER_CHOICES)}")
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text"):
            raise _InvalidParams("format must be json, markdown or text")
        try:
            changes = collect_changes(self.root, staged=staged, base=base, excludes=self.config.exclude)
            opt = optimize_context(
                self.root,
                changes,
                config=self.config,
                budget_tokens=budget_tokens,
                include_bodies=include_bodies,
                tokenizer=tokenizer,
            )
            return _tool_result(render_optimized_context(opt, fmt))
        except (GitError, ConfigError, ResourceLimitError, ValueError) as exc:
            return _tool_result(f"context optimization failed: {self._safe_error_text(exc)}", is_error=True)

    def _tool_context_rot(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"repo", "base", "staged", "format"})
        repo_flag = args.get("repo", False)
        if not isinstance(repo_flag, bool):
            raise _InvalidParams("repo must be a boolean")
        base, staged = _parse_diff_scope(args)
        if repo_flag and (base is not None or staged):
            raise _InvalidParams("repo cannot be combined with base or staged")
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text"):
            raise _InvalidParams("format must be json, markdown or text")
        try:
            changes = (
                None
                if repo_flag
                else collect_changes(self.root, staged=staged, base=base, excludes=self.config.exclude)
            )
            rep = detect_context_rot(self.root, changes=changes, config=self.config, full_repo=repo_flag)
            return _tool_result(render_context_rot(rep, fmt))
        except (GitError, ConfigError, ResourceLimitError, ValueError) as exc:
            return _tool_result(f"context rot check failed: {self._safe_error_text(exc)}", is_error=True)

    def _tool_validate_instructions(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"max_tokens_warning", "format"})
        max_tokens_warning = self._validate_int_range(
            args.get("max_tokens_warning", 3000),
            field="max_tokens_warning",
            min_val=1,
            max_val=500_000,
        )
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text"):
            raise _InvalidParams("format must be json, markdown or text")
        try:
            rep = validate_instructions(self.root, config=self.config, max_tokens_warning=max_tokens_warning)
            return _tool_result(render_instructions_report(rep, fmt))
        except (GitError, ConfigError, ResourceLimitError, ValueError) as exc:
            return _tool_result(f"instructions validation failed: {self._safe_error_text(exc)}", is_error=True)

    def _tool_verify_nl_claims(self, arguments: Any) -> dict[str, Any]:
        args = _validate_arguments(arguments, {"text", "base", "staged", "format"})
        raw_text = args.get("text")
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise _InvalidParams("text must be a non-empty string")
        if "\0" in raw_text:
            raise _InvalidParams("text contains forbidden null byte")
        if len(raw_text) > _MAX_NL_TEXT_LEN:
            raise _InvalidParams(f"text exceeds maximum length ({_MAX_NL_TEXT_LEN} chars)")
        base, staged = _parse_diff_scope(args)
        fmt = args.get("format", "json")
        if fmt not in ("json", "markdown", "text", "toml"):
            raise _InvalidParams("format must be json, markdown, text or toml")
        try:
            res = verify_natural_language_claims(
                self.root,
                raw_text,
                config=self.config,
                base=base,
                staged=staged,
                run_checks=False,
                policy=self.policy,
            )
            return _tool_result(render_nl_result(res, fmt))
        except (NLClaimError, GitError, ConfigError, PolicyError, ResourceLimitError, ValueError) as exc:
            return _tool_result(f"natural-language verification failed: {self._safe_error_text(exc)}", is_error=True)


def _read_bounded_line(stdin: IO[str], limit: int) -> tuple[str | None, bool]:
    """Read one line up to ``limit`` chars; returns (line, too_large)."""

    chunk = stdin.readline(limit + 1)
    if chunk == "":
        return None, False
    if len(chunk) > limit and not chunk.endswith("\n"):
        # Drain the rest of the oversized line without retaining it in memory.
        while True:
            discard = stdin.readline(65536)
            if not discard or discard.endswith("\n"):
                break
        return "", True
    return chunk, False


def serve_stdio(
    server: McpServer,
    stdin: IO[str],
    stdout: IO[str],
    *,
    max_message_bytes: int = MAX_MCP_MESSAGE_BYTES,
) -> int:
    """Serve bounded newline-delimited JSON-RPC messages until ``stdin`` reaches EOF."""

    while True:
        raw, too_large = _read_bounded_line(stdin, max_message_bytes)
        if raw is None:
            break
        if too_large:
            response: dict[str, Any] | None = _error_response(
                None,
                INVALID_REQUEST,
                f"request exceeds {max_message_bytes} byte limit",
            )
            stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            stdout.flush()
            continue

        line = raw.strip()
        if not line:
            continue
        try:
            message = parse_json_bounded(
                line,
                max_bytes=max_message_bytes,
                max_depth=DEFAULT_BUDGET.max_json_depth,
                label="MCP JSON-RPC message",
            )
        except ResourceLimitError as exc:
            response = _error_response(None, PARSE_ERROR, str(exc))
        else:
            response = server.handle_message(message)
        if response is None:
            continue
        stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
        stdout.flush()
    return 0


def run_server(
    root: Path,
    config: Config | None = None,
    *,
    policy: TrustedPolicy | None = None,
    trust_store: dict[str, object] | None = None,
) -> int:
    """Run the stdio server on the process standard streams."""

    server = McpServer(root, config, policy=policy, trust_store=trust_store)
    return serve_stdio(server, sys.stdin, sys.stdout)
