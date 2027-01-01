"""SEC rules: dangerous APIs and disabled transport security in added code."""

from __future__ import annotations

import re

from ..paths import is_code_path, is_doc_path, is_test_path
from . import make

_COMMENT_PREFIXES = ("#", "//", "/*", "*", "--")

# (label, detail, pattern) — matched literally, the source line is never echoed.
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


def check_sec001(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if not _scannable(change):
            continue
        for line in change.added:
            text = line.text
            if not text.strip() or _is_comment_line(text):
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
        for line in change.added:
            text = line.text
            if not text.strip() or _is_comment_line(text):
                continue
            for label, pattern in _TLS_PATTERNS:
                if pattern.search(text):
                    findings.append(
                        make("SEC002", f"{label} added", file=change.path, line=line.number)
                    )
                    break
    return findings
