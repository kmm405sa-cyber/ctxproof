"""Read-only MCP (Model Context Protocol) server over stdio.

Implements the newline-delimited JSON-RPC transport used by MCP stdio clients
for protocol versions 2024-11-05, 2025-03-26 and 2025-06-18. The server exposes
only read-only tools; it never writes files, never executes repository or
contract commands, and never performs network access.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import IO, Any

from . import __version__
from .catalog import RULES, rules_in_display_order
from .config import Config, ConfigError, load_config
from .depgraph import analyze_impact, render_impact_text
from .evidence import (
    EvidenceError,
    load_manifest,
    normalize_manifest_path,
    verify_manifest,
)
from .gitio import GitError, collect_changes, list_repo_files
from .languages import capability_matrix
from .render import render
from .scanner import scan
from .textsafe import clean_inline

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
NOT_INITIALIZED = -32002

_INSTRUCTIONS = (
    "ctxproof is an offline, read-only verification layer for code changes. "
    "Use ctxproof_check to verify the current change, ctxproof_list_rules and "
    "ctxproof_explain_rule to understand rules, ctxproof_impact to see affected "
    "dependents, and ctxproof_evidence_status to inspect an evidence manifest. "
    "All tools are read-only and never execute repository code."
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
            "Verify the integrity and state binding of a ctxproof evidence manifest "
            "(default .ctxproof/evidence.json). Read-only."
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
)


class _InvalidParams(Exception):
    pass


def _error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }
    return result


def _validate_arguments(arguments: Any, allowed: set[str]) -> dict[str, Any]:
    if arguments is None:
        return {}
    if not isinstance(arguments, dict):
        raise _InvalidParams("arguments must be an object")
    unknown = sorted(set(arguments) - allowed)
    if unknown:
        raise _InvalidParams(f"unknown argument(s): {', '.join(unknown)}")
    return arguments


class McpServer:
    """Protocol handler decoupled from stdio for in-process testing."""

    def __init__(self, root: Path, config: Config | None = None) -> None:
        self.root = root
        self.config = config or Config()
        self.initialized = False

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
        is_notification = "id" not in message
        request_id = message.get("id")
        if is_notification:
            # Notifications never receive a response. Mark initialization complete
            # on notifications/initialized; ignore other notifications.
            if method == "notifications/initialized" and self.initialized:
                return None
            return None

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
        return _error_response(request_id, METHOD_NOT_FOUND, f"method not found: {method}")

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
            return _error_response(request_id, INVALID_PARAMS, f"unknown tool: {name}")
        try:
            result = self._call_tool(name, arguments)
        except _InvalidParams as exc:
            return _error_response(request_id, INVALID_PARAMS, str(exc))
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
            rule_id = args.get("rule_id")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise _InvalidParams("rule_id must be a non-empty string")
            rule = RULES.get(rule_id.strip().upper())
            if rule is None:
                return _tool_result(
                    f"unknown rule '{clean_inline(rule_id)}'; call ctxproof_list_rules for IDs",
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
            base = args.get("base")
            staged = args.get("staged", False)
            fmt = args.get("format", "json")
            if base is not None and (not isinstance(base, str) or not base.strip()):
                raise _InvalidParams("base must be a non-empty string")
            if not isinstance(staged, bool):
                raise _InvalidParams("staged must be a boolean")
            if base is not None and staged:
                raise _InvalidParams("base and staged cannot be combined")
            if fmt not in ("json", "markdown", "text"):
                raise _InvalidParams("format must be json, markdown or text")
            try:
                report = scan(
                    self.root,
                    self.config,
                    staged=staged,
                    base=base.strip() if isinstance(base, str) else None,
                )
            except (GitError, ConfigError) as exc:
                return _tool_result(f"scan failed: {clean_inline(exc)}", is_error=True)
            return _tool_result(render(report, fmt))
        if name == "ctxproof_impact":
            args = _validate_arguments(arguments, {"base", "staged", "format"})
            base = args.get("base")
            staged = args.get("staged", False)
            fmt = args.get("format", "json")
            if base is not None and (not isinstance(base, str) or not base.strip()):
                raise _InvalidParams("base must be a non-empty string")
            if not isinstance(staged, bool):
                raise _InvalidParams("staged must be a boolean")
            if base is not None and staged:
                raise _InvalidParams("base and staged cannot be combined")
            if fmt not in ("json", "text"):
                raise _InvalidParams("format must be json or text")
            try:
                changes = collect_changes(
                    self.root,
                    staged=staged,
                    base=base.strip() if isinstance(base, str) else None,
                    excludes=self.config.exclude,
                )
                changed = sorted(changes.paths())
                impact = analyze_impact(
                    self.root,
                    changed,
                    list_repo_files(self.root),
                    exclude=self.config.exclude,
                )
            except GitError as exc:
                return _tool_result(f"impact analysis failed: {clean_inline(exc)}", is_error=True)
            text = (
                json.dumps(impact, indent=2, ensure_ascii=False) + "\n"
                if fmt == "json"
                else render_impact_text(impact)
            )
            return _tool_result(text)
        if name == "ctxproof_evidence_status":
            args = _validate_arguments(arguments, {"path"})
            rel = args.get("path", ".ctxproof/evidence.json")
            if not isinstance(rel, str) or not rel.strip():
                raise _InvalidParams("path must be a non-empty string")
            try:
                manifest = load_manifest(self.root, rel)
                status = verify_manifest(
                    self.root, manifest, manifest_path=normalize_manifest_path(rel)
                )
            except EvidenceError as exc:
                return _tool_result(
                    f"evidence check failed: {clean_inline(exc)}", is_error=True
                )
            return _tool_result(json.dumps(status, indent=2, ensure_ascii=False) + "\n")
        raise _InvalidParams(f"unknown tool: {name}")  # pragma: no cover


def serve_stdio(server: McpServer, stdin: IO[str], stdout: IO[str]) -> int:
    """Serve newline-delimited JSON-RPC messages until ``stdin`` reaches EOF."""

    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = _error_response(
                None, PARSE_ERROR, "parse error: invalid JSON"
            )
        else:
            response = server.handle_message(message)
        if response is None:
            continue
        stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
        stdout.flush()
    return 0


def run_server(root: Path, config: Config | None = None) -> int:
    """Run the stdio server on the process standard streams."""

    server = McpServer(root, config)
    return serve_stdio(server, sys.stdin, sys.stdout)
