"""Centralized resource budgets and bounded JSON/XML parsers."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

_XML_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)
_XML_INVALID = frozenset("\ufffe\uffff")


class ResourceLimitError(Exception):
    """Raised when untrusted structured data violates a strict resource cap."""


@dataclass(frozen=True)
class ResourceBudget:
    """Explicit resource limits for scanning, parsing, graphing, and MCP."""

    max_file_bytes: int = 2 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    max_files: int = 10_000
    max_diff_bytes: int = 64 * 1024 * 1024
    max_config_bytes: int = 1024 * 1024
    max_contract_bytes: int = 1024 * 1024
    max_manifest_bytes: int = 4 * 1024 * 1024
    max_baseline_bytes: int = 8 * 1024 * 1024
    max_json_depth: int = 64
    max_xml_bytes: int = 2 * 1024 * 1024
    max_xml_elements: int = 20_000
    max_ast_bytes: int = 2 * 1024 * 1024
    max_ast_lines: int = 25_000
    max_ast_nodes: int = 150_000
    max_graph_files: int = 5_000
    max_graph_edges: int = 25_000
    max_traversal_depth: int = 64
    max_mcp_message_bytes: int = 1024 * 1024
    max_capture_bytes: int = 512 * 1024
    max_submodule_depth: int = 2
    max_submodule_count: int = 32


DEFAULT_BUDGET = ResourceBudget()


@dataclass(frozen=True)
class LimitEvent:
    """Record of one resource cap reached during analysis (marks partial coverage)."""

    resource: str
    scope: str
    limit: int
    actual: int
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "resource": self.resource,
            "scope": self.scope,
            "limit": self.limit,
            "actual": self.actual,
            "detail": self.detail,
        }


@dataclass
class BudgetTracker:
    """Tracks resource consumption across a scan or evidence generation pass."""

    budget: ResourceBudget = DEFAULT_BUDGET
    files_processed: int = 0
    bytes_processed: int = 0
    events: list[LimitEvent] = field(default_factory=list)
    _seen_keys: set[tuple[str, str]] = field(default_factory=set)

    @property
    def coverage_complete(self) -> bool:
        return not self.events

    def record_event(
        self,
        *,
        resource: str,
        scope: str,
        limit: int,
        actual: int,
        detail: str,
    ) -> None:
        key = (resource, scope)
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        self.events.append(
            LimitEvent(
                resource=resource,
                scope=scope,
                limit=limit,
                actual=actual,
                detail=detail,
            )
        )

    def admit_file(self, path: str, byte_size: int) -> bool:
        """Check and account for a file read; returns False if over any budget."""

        if byte_size > self.budget.max_file_bytes:
            self.record_event(
                resource="file_bytes",
                scope=path,
                limit=self.budget.max_file_bytes,
                actual=byte_size,
                detail=f"file skipped ({byte_size} bytes exceeds {self.budget.max_file_bytes} limit)",
            )
            return False
        if self.files_processed + 1 > self.budget.max_files:
            self.record_event(
                resource="files_analyzed",
                scope=path,
                limit=self.budget.max_files,
                actual=self.files_processed + 1,
                detail=f"file budget exceeded (limit {self.budget.max_files} files)",
            )
            return False
        if self.bytes_processed + byte_size > self.budget.max_total_bytes:
            self.record_event(
                resource="total_bytes",
                scope=path,
                limit=self.budget.max_total_bytes,
                actual=self.bytes_processed + byte_size,
                detail=f"total byte budget exceeded (limit {self.budget.max_total_bytes} bytes)",
            )
            return False
        self.files_processed += 1
        self.bytes_processed += byte_size
        return True

    def to_dict(self) -> dict[str, object]:
        return {
            "coverage_complete": self.coverage_complete,
            "files_processed": self.files_processed,
            "bytes_processed": self.bytes_processed,
            "limit_events": [event.to_dict() for event in self.events],
        }


def measure_json_depth(text: str) -> int:
    """Compute maximum structural JSON nesting depth iteratively without recursion."""

    depth = 0
    max_depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch in "}]":
            depth = max(0, depth - 1)
    return max_depth


def parse_json_bounded(
    text: str,
    *,
    max_bytes: int = DEFAULT_BUDGET.max_manifest_bytes,
    max_depth: int = DEFAULT_BUDGET.max_json_depth,
    label: str = "JSON document",
) -> object:
    """Parse JSON after enforcing size and nesting-depth bounds."""

    raw_len = len(text.encode("utf-8", errors="replace"))
    if raw_len > max_bytes:
        raise ResourceLimitError(f"{label} exceeds {max_bytes} byte limit ({raw_len} bytes)")
    depth = measure_json_depth(text)
    if depth > max_depth:
        raise ResourceLimitError(f"{label} exceeds max JSON nesting depth {max_depth} (got {depth})")
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ResourceLimitError(f"malformed {label}: {exc}") from exc


def safe_parse_xml(
    text: str,
    *,
    max_bytes: int = DEFAULT_BUDGET.max_xml_bytes,
    max_elements: int = DEFAULT_BUDGET.max_xml_elements,
    max_depth: int = DEFAULT_BUDGET.max_json_depth,
    label: str = "XML report",
) -> ET.Element:
    """Parse XML safely with DTD/entity rejection, size, element, and depth limits."""

    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        raise ResourceLimitError(f"{label} exceeds {max_bytes} byte limit")
    if any(ch in _XML_INVALID or ord(ch) == 0 for ch in text):
        raise ResourceLimitError(f"{label} contains forbidden control or noncharacter bytes")
    if _XML_FORBIDDEN_DECL_RE.search(text):
        raise ResourceLimitError(f"{label} contains forbidden DOCTYPE/ENTITY declarations")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ResourceLimitError(f"malformed {label}: {exc}") from exc

    count = 0
    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > max_elements:
            raise ResourceLimitError(f"{label} exceeds maximum element count ({max_elements})")
        if depth > max_depth:
            raise ResourceLimitError(f"{label} exceeds maximum nesting depth ({max_depth})")
        for child in node:
            stack.append((child, depth + 1))
    return root
