"""SEC rules: dangerous APIs and disabled transport security in added code."""

from __future__ import annotations

import re

from .. import astpy, lang_parsers
from ..paths import is_code_path, is_doc_path, is_test_path, suffix
from . import make

_COMMENT_PREFIXES = ("#", "//", "/*", "*", "--")
_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})

# (label, detail, pattern) — matched literally on non-Python code lines (and unparseable Python fallback).
_DANGEROUS_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "dynamic code evaluation",
        "eval/exec call",
        re.compile(r"(?<![\w.$])(?:eval|exec)\s*\("),
    ),
    (
        "dynamic code evaluation",
        "Function constructor",
        re.compile(r"\bnew\s+Function\s*\("),
    ),
    (
        "unsafe YAML load",
        "yaml.load without SafeLoader",
        re.compile(r"\byaml\.load\s*\("),
    ),
    (
        "unsafe deserialization",
        "pickle/marshal/dill load",
        re.compile(r"\b(?:pickle|dill|marshal|cPickle)\s*\.\s*(?:load|loads)\s*\("),
    ),
    (
        "shell command execution",
        "os.system/os.popen",
        re.compile(r"\bos\.(?:system|popen)\s*\("),
    ),
    (
        "shell command execution",
        "child_process.exec",
        re.compile(r"\bchild_process\.exec(?:Sync)?\s*\("),
    ),
    (
        "shell command execution",
        "subprocess with shell=True",
        re.compile(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True"),
    ),
)

_TLS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "certificate verification disabled (requests verify flag)",
        re.compile(r"\bverify\s*=\s*False\b"),
    ),
    ("unverified SSL context created", re.compile(r"\b_create_unverified_context\b")),
    (
        "TLS certificate verification disabled (unverified SSL context mode)",
        re.compile(r"\bCERT_NONE\b"),
    ),
    (
        "TLS certificate verification disabled (Node.js request option)",
        re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
    ),
    (
        "TLS certificate verification disabled (Node.js environment variable)",
        re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0\b"),
    ),
    (
        "TLS certificate verification disabled (Go transport option)",
        re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
    ),
    (
        "TLS certificate verification disabled (git configuration)",
        re.compile(r"\bsslVerify\s*[= ]\s*false\b"),
    ),
    (
        "hostname verification disabled (Python SSL context)",
        re.compile(r"\bcheck_hostname\s*=\s*False\b"),
    ),
)


def _is_comment_line(text: str) -> bool:
    return text.lstrip().startswith(_COMMENT_PREFIXES)


def _scannable(change) -> bool:
    return (
        not change.is_deleted
        and is_code_path(change.path)
        and not is_doc_path(change.path)
        and not is_test_path(change.path)
    )


def _python_ast_hits_for_rule(ctx, change, target_rule: str) -> list[tuple[str, int]] | None:
    """Return AST-verified ``(message, line)`` hits for Python files, or ``None`` if unparseable."""

    text = ctx.read_text(change.path)
    if text is None:
        return None
    info = ctx.python_analysis(change.path, text)
    if not info.get("ok"):
        return None
    added_lines = {line.number for line in change.added}
    return [
        (str(msg), int(line))
        for rule_id, msg, line in info.get("security_hits", [])
        if rule_id == target_rule and (int(line) in added_lines or change.status == "added")
    ]


def _comment_stripped_lines(ctx, change, *, mask_strings: bool = False) -> list[str] | None:
    """Return comment-masked (and optionally string-masked) lines when readable."""
    if lang_parsers.detect_language(change.path) == "unknown":
        return None
    full_text = ctx.read_text(change.path)
    if full_text is None:
        return None
    if mask_strings:
        return lang_parsers.strip_comments_and_strings(change.path, full_text).splitlines()
    return lang_parsers.strip_comments(change.path, full_text).splitlines()


def check_sec001(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if not _scannable(change):
            continue
        if suffix(change.path) in _PYTHON_SUFFIXES:
            ast_hits = _python_ast_hits_for_rule(ctx, change, "SEC001")
            if ast_hits is not None:
                for message, line_no in ast_hits:
                    findings.append(make("SEC001", message, file=change.path, line=line_no))
                continue
        stripped_lines = _comment_stripped_lines(ctx, change, mask_strings=True)
        for line in change.added:
            text = (
                stripped_lines[line.number - 1]
                if stripped_lines is not None and 1 <= line.number <= len(stripped_lines)
                else line.text
            )
            if not text.strip() or (stripped_lines is None and _is_comment_line(text)):
                continue
            for label, detail, pattern in _DANGEROUS_PATTERNS:
                if not pattern.search(text):
                    continue
                if detail == "yaml.load without SafeLoader" and (
                    "SafeLoader" in text or "CSafeLoader" in text or "safe_load" in text
                ):
                    continue
                findings.append(
                    make("SEC001", f"{label} added ({detail})", file=change.path, line=line.number)
                )
                break
    return findings


def check_sec002(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if not _scannable(change):
            continue
        if suffix(change.path) in _PYTHON_SUFFIXES:
            ast_hits = _python_ast_hits_for_rule(ctx, change, "SEC002")
            if ast_hits is not None:
                for message, line_no in ast_hits:
                    findings.append(make("SEC002", message, file=change.path, line=line_no))
                continue
        stripped_lines = _comment_stripped_lines(ctx, change)
        for line in change.added:
            text = (
                stripped_lines[line.number - 1]
                if stripped_lines is not None and 1 <= line.number <= len(stripped_lines)
                else line.text
            )
            if not text.strip() or (stripped_lines is None and _is_comment_line(text)):
                continue
            for label, pattern in _TLS_PATTERNS:
                if pattern.search(text):
                    findings.append(
                        make("SEC002", f"{label} added", file=change.path, line=line.number)
                    )
                    break
    return findings
