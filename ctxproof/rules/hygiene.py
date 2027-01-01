"""QLT rules: code hygiene problems left in added lines."""

from __future__ import annotations

import re

from ..paths import is_code_path, is_doc_path, is_test_path
from . import make

_CONFLICT_START_RE = re.compile(r"^<{7}(?:\s|$)")
_CONFLICT_END_RE = re.compile(r"^>{7}(?:\s|$)")
_CONFLICT_MID_RE = re.compile(r"^={7}$")

_MARKER_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
_STUB_RE = re.compile(
    r"\bNotImplementedError\b|\bNotImplementedException\b|\b(?:todo|unimplemented)!\s*\("
)

_DEBUG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pdb.set_trace()", re.compile(r"\bpdb\.set_trace\s*\(")),
    ("breakpoint()", re.compile(r"^\s*breakpoint\s*\(\s*\)\s*(?:#.*)?$")),
    ("import pdb", re.compile(r"^\s*(?:import\s+pdb|from\s+pdb\s+import)\b")),
    (
        "ipdb / pudb / web_pdb breakpoint",
        re.compile(r"\b(?:ipdb|pudb|web_pdb)\.set_trace\s*\("),
    ),
    ("import ipdb", re.compile(r"^\s*import\s+(?:ipdb|pudb)\b")),
    ("debugger statement", re.compile(r"^\s*debugger\s*;?\s*(?://.*)?$")),
    ("Debugger.Break()", re.compile(r"\bDebugger\.Break\s*\(")),
    ("binding.pry", re.compile(r"\bbinding\.(?:pry|irb)\b")),
    ("xdebug_break()", re.compile(r"\bxdebug_break\s*\(")),
)


def check_qlt001(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        markdown_like = is_doc_path(change.path)
        for line in change.added:
            text = line.text
            if _CONFLICT_START_RE.match(text) or _CONFLICT_END_RE.match(text):
                findings.append(
                    make(
                        "QLT001",
                        f"merge conflict marker '{text[:7]}' added",
                        file=change.path,
                        line=line.number,
                    )
                )
            elif not markdown_like and _CONFLICT_MID_RE.match(text):
                findings.append(
                    make(
                        "QLT001",
                        "merge conflict marker '=======' added",
                        file=change.path,
                        line=line.number,
                    )
                )
    return findings


def check_qlt002(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if not is_code_path(change.path) or is_test_path(change.path):
            continue
        for line in change.added:
            text = line.text
            marker = _MARKER_RE.search(text)
            if marker is not None:
                findings.append(
                    make(
                        "QLT002",
                        f"placeholder marker '{marker.group(1)}' added",
                        file=change.path,
                        line=line.number,
                    )
                )
                continue
            stub = _STUB_RE.search(text)
            if stub is not None:
                token = stub.group(0)
                if token.startswith("NotImplemented"):
                    label = token
                else:
                    label = token.split("!", 1)[0].strip() + "!()"
                findings.append(
                    make(
                        "QLT002",
                        f"unimplemented stub marker added ({label})",
                        file=change.path,
                        line=line.number,
                    )
                )
    return findings


def check_qlt003(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if not is_code_path(change.path) or is_doc_path(change.path):
            continue
        for line in change.added:
            for label, pattern in _DEBUG_PATTERNS:
                if pattern.search(line.text):
                    findings.append(
                        make(
                            "QLT003",
                            f"debug statement added ({label})",
                            file=change.path,
                            line=line.number,
                        )
                    )
                    break
    return findings
