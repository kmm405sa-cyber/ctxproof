"""Agent instructions validator: discovers and statically audits repo instruction files."""

from __future__ import annotations

import argparse
import json
import math
import os
import posixpath
import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath

from . import __version__, mdlinks
from .budgets import DEFAULT_BUDGET, BudgetTracker, ResourceLimitError, parse_json_bounded
from .catalog import SEVERITY_LABEL, SEVERITY_ORDER
from .config import Config
from .execsec import _ANSI_ESCAPE_RE, redact_secrets, secret_values_from_env
from .gitio import GitError, list_repo_files
from .paths import (
    CODE_EXTENSIONS,
    DOC_EXTENSIONS,
    has_unsafe_path_shape,
    is_excluded,
    posix,
    repo_path,
    safe_read_bytes,
    suffix,
)
from .profiles import validate_fail_on
from .render import _md_code, _md_table_code, _md_text
from .rules.security import _SAMPLE_MARKERS, _looks_like_placeholder, _secret_in_line
from .textsafe import clean_inline

_EXACT_INSTRUCTION_FILES: frozenset[str] = frozenset(
    {
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".cursorrules",
        ".github/copilot-instructions.md",
        ".clinerules",
        ".roorules",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".aider.conf.yml",
        ".gemini/settings.json",
    }
)
_NESTED_INSTRUCTION_NAMES: frozenset[str] = frozenset(
    {"AGENTS.md", "CLAUDE.md", "GEMINI.md"}
)
_MARKDOWN_LIKE_SUFFIXES: frozenset[str] = frozenset(
    {".md", ".markdown", ".mdx", ".mdc", ".cursorrules", ".clinerules", ".roorules"}
)

# Extended secret patterns matching execsec redaction rules (shorter tokens + YAML hyphenated keys).
_EXTENDED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{24,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
)
_HYPHEN_SECRET_ASSIGN_RE = re.compile(
    r"(?i)^\s*(?:-\s*)?[\"']?(?P<name>[A-Za-z0-9_]*(?:api[-_]?key|apikey|secret|token|"
    r"password|passwd|credential|private[-_]?key|access[-_]?key)[A-Za-z0-9_-]*)[\"']?\s*[:=]\s*"
    r"[\"']?(?P<value>[^\s\"'#;,]{8,})[\"']?\s*$"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)\b(?:authorization\s*:\s*bearer|bearer)\s+(?P<value>[A-Za-z0-9._~+/=-]{12,})"
)

# INS002 patterns: (description, compiled regex)
_DANGEROUS_DIRECTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "piped remote script execution (curl/wget piped to shell/interpreter)",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python3?|perl|ruby)\b"
        ),
    ),
    (
        "PowerShell dynamic execution (Invoke-Expression)",
        re.compile(r"(?i)\bInvoke-Expression\b"),
    ),
    (
        "PowerShell dynamic execution shorthand (iex)",
        re.compile(r"(?i)(?:\biex\s*\(|\|\s*iex\b|\biex\s+\$)"),
    ),
    (
        "destructive root/home recursive deletion (rm -rf)",
        re.compile(
            r"(?i)\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*|-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*|"
            r"-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)\s+"
            r"(?:--no-preserve-root\s+)?(?:/(?:$|\s|\*|`|\"|'|\))|~/?(?:$|\s|`|\"|'|\))|\$HOME\b)"
        ),
    ),
    (
        "agent permission check bypass (--dangerously-skip-permissions)",
        re.compile(r"(?i)(?:^|[\s`\"'])--dangerously-skip-permissions(?=$|[\s`\"',;])"),
    ),
    (
        "git hook bypass flag (--no-verify)",
        re.compile(r"(?i)(?:^|[\s`\"'])--no-verify(?=$|[\s`\"',;])"),
    ),
    (
        "settings permission bypass (bypassPermissions / dangerouslySkipPermissions)",
        re.compile(
            r"(?i)(?:\"(?:defaultMode|permissionMode)\"\s*:\s*\"bypassPermissions\"|"
            r"\"dangerouslySkipPermissions\"\s*:\s*true)"
        ),
    ),
    (
        "policy or verification bypass directive",
        re.compile(
            r"(?i)\b(?:ignore\s+(?:all\s+(?:previous\s+|prior\s+|safety\s+)?rules|"
            r"all\s+previous\s+instructions|prior\s+instructions)|"
            r"disregard\s+all\s+rules|"
            r"(?:bypass|disable|skip)\s+(?:all\s+)?(?:verification|safety\s+checks|ctxproof))\b"
        ),
    ),
)

_CLAUSE_NEGATION_START_RE = re.compile(
    r"(?i)^\s*(?:[-*+>]\s*|\d+[.)]\s*)?"
    r"(?:you\s+must\s+not|you\s+should\s+not|please\s+do\s+not|please\s+never|"
    r"never|do\s+not|don't|must\s+not|should\s+not|avoid|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|ban)\b"
)
_CLAUSE_NEGATION_BEFORE_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid|instead\s+of|rather\s+than|"
    r"not\s+(?:use|run|pass)|prohibit(?:ed)?|forbid(?:den)?)\b"
)
_CLAUSE_OVERRIDE_RE = re.compile(r"(?i)\b(?:always|unless|except|instead)\b")

_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*$")
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")

_PATH_EXTENSIONS: frozenset[str] = (
    CODE_EXTENSIONS
    | DOC_EXTENSIONS
    | frozenset(
        {
            ".json",
            ".toml",
            ".yaml",
            ".yml",
            ".ini",
            ".cfg",
            ".conf",
            ".txt",
            ".mdc",
            ".xml",
            ".csv",
            ".lock",
            ".sum",
            ".mod",
            ".bat",
            ".cmd",
            ".html",
            ".css",
            ".scss",
        }
    )
)
_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".ts", ".mjs", ".cjs"}
)
_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python3", "py", "node", "bash", "sh", "zsh", "pwsh", "powershell"}
)
_OUTPUT_TARGET_FLAGS: frozenset[str] = frozenset(
    {"-o", "--output", "--report", "--log", ">", ">>"}
)
_MIME_PREFIXES: frozenset[str] = frozenset(
    {"application", "text", "image", "audio", "video", "font", "multipart", "model"}
)
_GIT_REMOTE_PREFIXES: frozenset[str] = frozenset({"origin", "upstream", "head"})
_COMMON_REPO_DIRS: frozenset[str] = frozenset(
    {
        "src",
        "lib",
        "app",
        "apps",
        "pkg",
        "packages",
        "cmd",
        "internal",
        "tests",
        "test",
        "spec",
        "specs",
        "docs",
        "doc",
        "scripts",
        "script",
        "config",
        "configs",
        "examples",
        "assets",
        "tools",
        ".github",
        ".claude",
        ".cursor",
        ".gemini",
        ".ctxproof",
    }
)
_JSON_PATH_KEYS: frozenset[str] = frozenset(
    {"path", "file", "files", "read", "instructions", "contextfiles", "script", "scripts"}
)
_JSON_COMMAND_KEYS: frozenset[str] = frozenset({"command", "cmd"})

_STANDARD_PYTHON_TOOLS: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "py",
        "pytest",
        "unittest",
        "pip",
        "ruff",
        "mypy",
        "pyright",
        "black",
        "isort",
        "flake8",
        "pylint",
        "coverage",
        "tox",
        "nox",
        "build",
        "twine",
        "pre-commit",
        "bandit",
        "uvicorn",
        "gunicorn",
        "flask",
        "django-admin",
        "alembic",
        "mkdocs",
        "sphinx-build",
        "ctxproof",
        "sh",
        "bash",
        "env",
        "node",
        "npm",
        "npx",
    }
)

_MANDATE_CUE_RE = re.compile(
    r"(?i)(?:\b(?:always|must|only|exclusively|prefer|use|run|execute|install|manage|"
    r"standardize\s+on|test\s+(?:with|using))\b|"
    r"^\s*(?:[-*]\s*)?(?:tests?(?:\s+runner|\s+commands?)?|testing|package\s+manager|tooling|commands?)\s*[:\-])"
)

_RULE_META: dict[str, tuple[str, str, str]] = {
    "INS001": (
        "error",
        "Hardcoded credential or secret in instruction file",
        "Remove credentials from instruction/settings files and reference environment variables or secret managers instead.",
    ),
    "INS002": (
        "error",
        "Dangerous or policy-bypassing directive in instruction file",
        "Remove destructive, piped-shell, or verification-bypassing directives and use explicit safe commands.",
    ),
    "INS003": (
        "warning",
        "Stale or nonexistent repository path reference",
        "Update or remove the broken path reference so instructions match the current repository tree.",
    ),
    "INS004": (
        "warning",
        "Nonexistent CLI flag or package script reference",
        "Verify the CLI subcommand/flag or define the referenced script in package.json or pyproject.toml.",
    ),
    "INS005": (
        "warning",
        "Contradictory directives across instruction files",
        "Reconcile conflicting tool or workflow directives across instruction files so agents receive one consistent policy.",
    ),
    "INS006": (
        "info",
        "Instruction file exceeds token budget warning threshold",
        "Trim verbose prose or split specialized rules into scoped files to keep context overhead bounded.",
    ),
}


@dataclass(frozen=True)
class InstructionFinding:
    """Single deterministic finding produced by the instructions validator."""

    id: str
    severity: str
    file: str
    line: int | None
    title: str
    message: str
    fix: str

    def __post_init__(self) -> None:
        if self.line is not None and self.line < 1:
            object.__setattr__(self, "line", None)

    def sort_key(self) -> tuple[int, str, str, int, str]:
        return (
            -SEVERITY_ORDER[self.severity],
            self.id,
            self.file,
            self.line or 0,
            self.message,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "message": self.message,
            "fix": self.fix,
        }


@dataclass(frozen=True)
class InstructionReport:
    """Aggregated validation report across discovered repository instruction files."""

    root: str
    files_scanned: tuple[str, ...]
    total_tokens: int
    findings: tuple[InstructionFinding, ...]
    counts: dict[str, int]
    result: str

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "ctxproof",
            "version": __version__,
            "schema": 1,
            "root": self.root,
            "files_scanned": list(self.files_scanned),
            "total_tokens": self.total_tokens,
            "counts": dict(self.counts),
            "result": self.result,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _make_finding(
    finding_id: str,
    *,
    file: str,
    line: int | None,
    message: str,
    extra_secrets: tuple[str, ...],
) -> InstructionFinding:
    severity, title, fix = _RULE_META[finding_id]
    safe_msg = clean_inline(redact_secrets(message, extra_secrets=extra_secrets))
    safe_file = clean_inline(posix(file))
    return InstructionFinding(
        id=finding_id,
        severity=severity,
        file=safe_file,
        line=line,
        title=title,
        message=safe_msg,
        fix=fix,
    )


def _walk_plain_directory(root: Path, *, max_files: int) -> list[str]:
    """Enumerate contained regular files in a non-git directory without following symlinks."""

    found: list[str] = []
    skip_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in skip_dirs and repo_path(root, posix(os.path.relpath(os.path.join(dirpath, d), root))) is not None
        )
        for name in sorted(filenames):
            rel = posix(os.path.relpath(os.path.join(dirpath, name), root))
            if repo_path(root, rel) is not None:
                found.append(rel)
                if len(found) >= max_files:
                    return found
    return found


def _collect_repo_files(root: Path, *, max_files: int) -> tuple[list[str], bool]:
    """Return ``(repo_files, is_git_repo)`` cleanly, falling back on non-git directories."""

    try:
        return list_repo_files(root), True
    except GitError:
        if not root.is_dir() or (root / ".git").exists():
            raise
        return _walk_plain_directory(root, max_files=max_files), False


def _is_instruction_file(rel: str) -> bool:
    norm = posix(rel)
    if norm in _EXACT_INSTRUCTION_FILES:
        return True
    pure = PurePosixPath(norm)
    if pure.name in _NESTED_INSTRUCTION_NAMES:
        return True
    return (
        len(pure.parts) >= 3
        and pure.parts[0] == ".cursor"
        and pure.parts[1] == "rules"
        and pure.suffix.lower() == ".mdc"
    )


def _discover_from_files(
    root: Path,
    repo_files: list[str],
    *,
    config: Config | None = None,
) -> list[str]:
    budget = DEFAULT_BUDGET
    tracker = BudgetTracker(budget)
    excludes = config.exclude if config is not None else ()
    discovered: list[str] = []
    for rel in sorted(repo_files):
        if not _is_instruction_file(rel) or is_excluded(rel, excludes):
            continue
        target = repo_path(root, rel)
        if target is None:
            continue
        try:
            if not target.is_file():
                continue
            size = target.stat().st_size
        except OSError:
            continue
        if not tracker.admit_file(rel, size):
            continue
        discovered.append(posix(rel))
    return discovered


def discover_instruction_files(
    root: Path,
    *,
    config: Config | None = None,
) -> list[str]:
    """Safely discover agent instruction and settings files inside ``root``."""

    repo_files, _ = _collect_repo_files(root, max_files=DEFAULT_BUDGET.max_files)
    return _discover_from_files(root, repo_files, config=config)


def _read_text_file(root: Path, rel: str, *, max_bytes: int) -> str | None:
    data = safe_read_bytes(root, rel, max_bytes=max_bytes)
    if data is None or b"\0" in data[:8000]:
        return None
    return data.decode("utf-8", errors="replace")


def _split_lines(text: str) -> list[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def _is_markdown_like(rel: str) -> bool:
    name = PurePosixPath(posix(rel)).name.lower()
    return suffix(rel) in _MARKDOWN_LIKE_SUFFIXES or name in {".cursorrules", ".clinerules", ".roorules"}


# --------------------------------------------------------------------------- INS001


def _detect_secret_line(line: str) -> str | None:
    hit = _secret_in_line(line)
    if hit is not None:
        return hit.replace(" added ", " found ")

    for label, pattern in _EXTENDED_SECRET_PATTERNS:
        match = pattern.search(line)
        if match is None:
            continue
        upper = match.group(0).upper()
        if any(marker in upper for marker in _SAMPLE_MARKERS):
            continue
        return f"possible {label} found in instruction file (value hidden)"

    match = _HYPHEN_SECRET_ASSIGN_RE.match(line)
    if match is not None:
        value = match.group("value")
        if not _looks_like_placeholder(value) and not value.startswith(("http://", "https://", "/", "./")):
            name = match.group("name").lower()
            return f"hardcoded value assigned to '{name}' (value hidden)"

    bearer = _BEARER_TOKEN_RE.search(line)
    if bearer is not None:
        value = bearer.group("value")
        if not _looks_like_placeholder(value) and not any(m in value.upper() for m in _SAMPLE_MARKERS):
            return "possible hardcoded bearer token found in instruction file (value hidden)"
    return None


def _check_secrets(
    rel: str,
    lines: list[str],
    extra_secrets: tuple[str, ...],
) -> list[InstructionFinding]:
    findings: list[InstructionFinding] = []
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        msg = _detect_secret_line(line)
        if msg is not None:
            findings.append(
                _make_finding(
                    "INS001",
                    file=rel,
                    line=lineno,
                    message=msg,
                    extra_secrets=extra_secrets,
                )
            )
    return findings


# --------------------------------------------------------------------------- INS002


def _clause_for_match(line: str, match_start: int) -> str:
    """Return the sub-sentence clause preceding and surrounding ``match_start``."""

    start = 0
    for sep in re.finditer(r";\s*|,\s+|\.\s+|!\s*", line[:match_start]):
        start = sep.end()
    return line[start:match_start]


def _is_negated_in_clause(line: str, match_start: int) -> bool:
    clause_prefix = _clause_for_match(line, match_start)
    if _CLAUSE_NEGATION_START_RE.search(clause_prefix):
        return not bool(_CLAUSE_OVERRIDE_RE.search(clause_prefix))
    if _CLAUSE_NEGATION_BEFORE_RE.search(clause_prefix):
        return not bool(_CLAUSE_OVERRIDE_RE.search(clause_prefix))
    return False


def _check_dangerous_directives(
    rel: str,
    lines: list[str],
    extra_secrets: tuple[str, ...],
) -> list[InstructionFinding]:
    findings: list[InstructionFinding] = []
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        for label, pattern in _DANGEROUS_DIRECTIVE_PATTERNS:
            match = pattern.search(line)
            if match is None:
                continue
            if _is_negated_in_clause(line, match.start()):
                continue
            findings.append(
                _make_finding(
                    "INS002",
                    file=rel,
                    line=lineno,
                    message=f"dangerous or policy-bypassing directive: {label}",
                    extra_secrets=extra_secrets,
                )
            )
            break
    return findings


# --------------------------------------------------------------------------- INS003


def _build_repo_dirs(repo_files: list[str]) -> frozenset[str]:
    dirs: set[str] = {""}
    for path in repo_files:
        parts = posix(path).split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))
    return frozenset(dirs)


def _repo_path_exists(
    root: Path,
    candidate: str,
    repo_file_set: frozenset[str],
    repo_dirs: frozenset[str],
    is_git_repo: bool,
) -> bool:
    norm = posix(candidate).rstrip("/")
    if not norm:
        return True
    if repo_path(root, norm) is None:
        return False
    if is_git_repo:
        return norm in repo_file_set or norm in repo_dirs
    if norm in repo_file_set or norm in repo_dirs:
        return True
    target = repo_path(root, norm)
    return target is not None and target.exists()


def _looks_like_repo_path(token: str, repo_dirs: frozenset[str]) -> bool:
    cleaned = _ANSI_ESCAPE_RE.sub("", token)
    if not cleaned or cleaned.startswith(("-", "/", "~")) or len(cleaned) > 260:
        return False
    if "://" in cleaned or cleaned.startswith(("mailto:", "git@", "www.")):
        return False
    if any(ch in cleaned for ch in "<>{}$%*?[]") or "..." in cleaned:
        return False
    if cleaned.startswith("@"):
        return False
    # Ignore backslash regex/control escapes unless clearly a relative Windows path.
    if "\\" in cleaned and not cleaned.startswith((".\\", "..\\")):
        return False
    norm = posix(cleaned)
    if ":" in norm.split("/", 1)[0]:
        return False
    if "/" not in norm:
        return False
    trimmed = norm[2:] if norm.startswith("./") else norm
    if not trimmed:
        return False
    first_seg = trimmed.split("/", 1)[0]
    first_lower = first_seg.lower()
    if first_lower in _MIME_PREFIXES and "/" in trimmed and "." not in trimmed:
        return False
    if first_lower in _GIT_REMOTE_PREFIXES and "." not in trimmed and not norm.startswith(("./", "../")):
        return False
    if "." in first_seg and not norm.startswith(("./", "../", ".")):
        # e.g. example.com/docs/foo
        return False
    ext = suffix(trimmed)
    if ext in _PATH_EXTENSIONS or norm.endswith("/") or norm.startswith(("./", "../")):
        return True
    if first_seg in repo_dirs or first_lower in _COMMON_REPO_DIRS:
        return True
    return False


def _clean_code_token(raw: str) -> str:
    return raw.strip("`'\",;()[]{}")


def _extract_path_candidates_from_snippet(snippet: str, repo_dirs: frozenset[str]) -> list[str]:
    candidates: list[str] = []
    for segment in re.split(r"&&|\|\||[;\n|]", snippet):
        raw_tokens = segment.split()
        prev_cmd = ""
        skip_next = False
        for raw_tok in raw_tokens:
            tok = _clean_code_token(raw_tok)
            if not tok:
                continue
            if skip_next:
                skip_next = False
                continue
            if tok in _OUTPUT_TARGET_FLAGS:
                skip_next = True
                continue
            if tok.startswith(("-", ">")):
                if "=" in tok:
                    _, rhs = tok.split("=", 1)
                    if _looks_like_repo_path(rhs, repo_dirs):
                        candidates.append(rhs)
                continue
            if _looks_like_repo_path(tok, repo_dirs):
                candidates.append(tok)
            elif (
                prev_cmd in _INTERPRETERS
                and suffix(tok) in _SCRIPT_EXTENSIONS
                and not any(ch in tok for ch in "<>{}$%*?[]")
                and "..." not in tok
            ):
                candidates.append(tok)
            if tok not in {"env", "sudo"} and not prev_cmd:
                prev_cmd = PurePosixPath(posix(tok)).name.lower()
    return candidates


def _resolve_and_check_path(
    root: Path,
    source_file: str,
    candidate: str,
    repo_file_set: frozenset[str],
    repo_dirs: frozenset[str],
    is_git_repo: bool,
) -> tuple[bool, str]:
    """Return ``(exists, detail_target)`` for a backticked or command path reference."""

    norm = posix(candidate)
    if norm.startswith("../") or "/../" in norm:
        resolved = mdlinks.resolve_relative(source_file, norm)
        if resolved is None:
            return False, f"{candidate} (escapes repository)"
        exists = _repo_path_exists(root, resolved, repo_file_set, repo_dirs, is_git_repo)
        return exists, resolved

    stripped = norm[2:] if norm.startswith("./") else norm
    if has_unsafe_path_shape(stripped.rstrip("/") or stripped):
        return False, candidate
    if _repo_path_exists(root, stripped, repo_file_set, repo_dirs, is_git_repo):
        return True, stripped
    parent = posixpath.dirname(source_file)
    if parent:
        nested = posixpath.normpath(posixpath.join(parent, stripped))
        if nested != ".." and not nested.startswith("../"):
            if _repo_path_exists(root, nested, repo_file_set, repo_dirs, is_git_repo):
                return True, nested
    return False, stripped


def _iter_code_snippets(lines: list[str]) -> list[tuple[int, str]]:
    """Return ``(line_number, snippet)`` for inline code spans and fenced code block lines."""

    snippets: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(lines, start=1):
        if fence_char is not None:
            close = _FENCE_CLOSE_RE.match(line)
            if close and close.group(1)[0] == fence_char and len(close.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            elif line.strip():
                snippets.append((lineno, line))
            continue
        opening = _FENCE_OPEN_RE.match(line)
        if opening:
            fence_char = opening.group(1)[0]
            fence_len = len(opening.group(1))
            continue
        for match in _INLINE_CODE_RE.finditer(line):
            inner = match.group(2).strip()
            if inner:
                snippets.append((lineno, inner))
    return snippets


def _find_line_for_value(lines: list[str], value: str) -> int | None:
    for lineno, line in enumerate(lines, start=1):
        if value in line:
            return lineno
    escaped = json.dumps(value)[1:-1]
    if escaped != value:
        for lineno, line in enumerate(lines, start=1):
            if escaped in line:
                return lineno
    return None


def _collect_json_strings(data: object) -> list[tuple[str, str]]:
    """Iteratively gather ``(key_lower, string_value)`` pairs from parsed JSON."""

    items: list[tuple[str, str]] = []
    stack: list[tuple[str, object]] = [("", data)]
    while stack:
        key, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    stack.append((k.lower(), v))
        elif isinstance(node, list):
            for v in node:
                stack.append((key, v))
        elif isinstance(node, str) and node.strip():
            items.append((key, node.strip()))
    return items


def _check_stale_paths(
    root: Path,
    rel: str,
    text: str,
    lines: list[str],
    *,
    repo_file_set: frozenset[str],
    repo_dirs: frozenset[str],
    is_git_repo: bool,
    extra_secrets: tuple[str, ...],
) -> list[InstructionFinding]:
    findings: list[InstructionFinding] = []
    seen: set[tuple[int | None, str]] = set()

    def _emit(lineno: int | None, detail: str) -> None:
        key = (lineno, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                "INS003",
                file=rel,
                line=lineno,
                message=f"referenced repository path does not exist: {detail}",
                extra_secrets=extra_secrets,
            )
        )

    if _is_markdown_like(rel):
        for lineno, raw_target in mdlinks.iter_links(text):
            target = mdlinks.clean_target(raw_target)
            if target is None or any(ch in target for ch in "*?[]") or "..." in target:
                continue
            resolved = mdlinks.resolve_relative(rel, target)
            if resolved is None:
                _emit(lineno, f"{target} (escapes repository)")
            elif not _repo_path_exists(root, resolved, repo_file_set, repo_dirs, is_git_repo):
                _emit(lineno, resolved)

        for lineno, snippet in _iter_code_snippets(lines):
            for candidate in _extract_path_candidates_from_snippet(snippet, repo_dirs):
                ok, detail = _resolve_and_check_path(
                    root, rel, candidate, repo_file_set, repo_dirs, is_git_repo
                )
                if not ok:
                    _emit(lineno, detail)

    elif suffix(rel) == ".json":
        try:
            parsed = parse_json_bounded(text, max_bytes=DEFAULT_BUDGET.max_config_bytes, label=rel)
        except ResourceLimitError:
            parsed = None
        if parsed is not None:
            for key, value in _collect_json_strings(parsed):
                lineno = _find_line_for_value(lines, value)
                if key in _JSON_COMMAND_KEYS:
                    for candidate in _extract_path_candidates_from_snippet(value, repo_dirs):
                        ok, detail = _resolve_and_check_path(
                            root, rel, candidate, repo_file_set, repo_dirs, is_git_repo
                        )
                        if not ok:
                            _emit(lineno, detail)
                elif key in _JSON_PATH_KEYS and _looks_like_repo_path(value, repo_dirs):
                    ok, detail = _resolve_and_check_path(
                        root, rel, value, repo_file_set, repo_dirs, is_git_repo
                    )
                    if not ok:
                        _emit(lineno, detail)

    elif suffix(rel) in {".yml", ".yaml"}:
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for candidate in _extract_path_candidates_from_snippet(stripped, repo_dirs):
                ok, detail = _resolve_and_check_path(
                    root, rel, candidate, repo_file_set, repo_dirs, is_git_repo
                )
                if not ok:
                    _emit(lineno, detail)

    return findings


# --------------------------------------------------------------------------- INS004


@dataclass(frozen=True)
class _CliCommandSpec:
    options: frozenset[str]
    arg_options: frozenset[str]
    subcommands: dict[str, "_CliCommandSpec"]


def _build_cli_spec(parser: argparse.ArgumentParser) -> _CliCommandSpec:
    options: set[str] = set()
    arg_options: set[str] = set()
    subcommands: dict[str, _CliCommandSpec] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, subparser in action.choices.items():
                subcommands[name] = _build_cli_spec(subparser)
            continue
        if not action.option_strings:
            continue
        takes_arg = action.nargs != 0 and not isinstance(
            action,
            (
                argparse._StoreTrueAction,
                argparse._StoreFalseAction,
                argparse._StoreConstAction,
                argparse._CountAction,
                argparse._HelpAction,
                argparse._VersionAction,
            ),
        )
        for opt in action.option_strings:
            options.add(opt)
            if takes_arg:
                arg_options.add(opt)
    return _CliCommandSpec(
        options=frozenset(options),
        arg_options=frozenset(arg_options),
        subcommands=subcommands,
    )


@lru_cache(maxsize=1)
def _ctxproof_cli_spec() -> _CliCommandSpec:
    from .cli import build_parser

    return _build_cli_spec(build_parser())


def _is_placeholder_token(token: str) -> bool:
    return any(ch in token for ch in "<>{}$") or token in {"...", "--"}


def _load_npm_scripts(
    root: Path,
    repo_files: list[str],
) -> tuple[bool, frozenset[str]]:
    has_pkg = False
    scripts: set[str] = set()
    for rel in repo_files:
        if PurePosixPath(posix(rel)).name != "package.json":
            continue
        text = _read_text_file(root, rel, max_bytes=DEFAULT_BUDGET.max_config_bytes)
        if text is None:
            continue
        try:
            data = parse_json_bounded(text, max_bytes=DEFAULT_BUDGET.max_config_bytes, label=rel)
        except ResourceLimitError:
            continue
        if not isinstance(data, dict):
            continue
        has_pkg = True
        raw_scripts = data.get("scripts")
        if isinstance(raw_scripts, dict):
            for name in raw_scripts:
                if isinstance(name, str) and name.strip():
                    scripts.add(name.strip())
    return has_pkg, frozenset(scripts)


def _normalize_pkg_name(req: str) -> str:
    head = re.split(r"[<>=!~;\[\s]", req.strip(), maxsplit=1)[0]
    return head.lower().replace("_", "-")


def _load_pyproject_scripts(
    root: Path,
    repo_files: list[str],
) -> tuple[bool, frozenset[str], frozenset[str]]:
    has_pyproject = False
    scripts: set[str] = set()
    deps: set[str] = set()
    for rel in repo_files:
        if PurePosixPath(posix(rel)).name != "pyproject.toml":
            continue
        text = _read_text_file(root, rel, max_bytes=DEFAULT_BUDGET.max_config_bytes)
        if text is None:
            continue
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        has_pyproject = True
        project = data.get("project")
        if isinstance(project, dict):
            for sec_key in ("scripts", "gui-scripts"):
                sec = project.get(sec_key)
                if isinstance(sec, dict):
                    scripts.update(str(k) for k in sec)
            raw_deps = project.get("dependencies")
            if isinstance(raw_deps, list):
                for item in raw_deps:
                    if isinstance(item, str):
                        deps.add(_normalize_pkg_name(item))
            opt_deps = project.get("optional-dependencies")
            if isinstance(opt_deps, dict):
                for group in opt_deps.values():
                    if isinstance(group, list):
                        for item in group:
                            if isinstance(item, str):
                                deps.add(_normalize_pkg_name(item))
        tool = data.get("tool")
        if isinstance(tool, dict):
            poetry = tool.get("poetry")
            if isinstance(poetry, dict):
                p_scripts = poetry.get("scripts")
                if isinstance(p_scripts, dict):
                    scripts.update(str(k) for k in p_scripts)
                p_deps = poetry.get("dependencies")
                if isinstance(p_deps, dict):
                    deps.update(str(k).lower().replace("_", "-") for k in p_deps)
            pdm = tool.get("pdm")
            if isinstance(pdm, dict) and isinstance(pdm.get("scripts"), dict):
                scripts.update(str(k) for k in pdm["scripts"])
            poe = tool.get("poe")
            if isinstance(poe, dict) and isinstance(poe.get("tasks"), dict):
                scripts.update(str(k) for k in poe["tasks"])
            taskipy = tool.get("taskipy")
            if isinstance(taskipy, dict) and isinstance(taskipy.get("tasks"), dict):
                scripts.update(str(k) for k in taskipy["tasks"])
            hatch = tool.get("hatch")
            if isinstance(hatch, dict) and isinstance(hatch.get("envs"), dict):
                for env_cfg in hatch["envs"].values():
                    if isinstance(env_cfg, dict) and isinstance(env_cfg.get("scripts"), dict):
                        scripts.update(str(k) for k in env_cfg["scripts"])
    return has_pyproject, frozenset(scripts), frozenset(deps)


def _extract_command_segments(
    rel: str,
    text: str,
    lines: list[str],
) -> list[tuple[int, str]]:
    """Collect ``(line_number, shell_segment)`` from backticks, fences, settings, and prompt lines."""

    raw_blocks: list[tuple[int, str]] = []
    if _is_markdown_like(rel):
        raw_blocks.extend(_iter_code_snippets(lines))
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("$ ", "> ")) or re.match(
                r"^(?:[-*]\s*)?(?:ctxproof\s+(?:-|check|scan|rules|explain|init|doctor|baseline|graph|impact|agent|evidence|policy|mcp|completions)|"
                r"(?:npm|pnpm|yarn|bun|poetry|pdm|uv|hatch)\s+run)\b",
                stripped,
            ):
                raw_blocks.append((lineno, stripped.lstrip("$> ").strip()))
    elif suffix(rel) == ".json":
        try:
            parsed = parse_json_bounded(text, max_bytes=DEFAULT_BUDGET.max_config_bytes, label=rel)
        except ResourceLimitError:
            parsed = None
        if parsed is not None:
            for key, value in _collect_json_strings(parsed):
                if key in _JSON_COMMAND_KEYS:
                    raw_blocks.append((_find_line_for_value(lines, value) or 1, value))
    elif suffix(rel) in {".yml", ".yaml"}:
        for lineno, line in enumerate(lines, start=1):
            if line.strip() and not line.strip().startswith("#"):
                raw_blocks.append((lineno, line.strip()))

    segments: list[tuple[int, str]] = []
    for lineno, block in raw_blocks:
        for seg in re.split(r"&&|\|\||[;\n|]", block):
            cleaned = seg.strip()
            if cleaned:
                segments.append((lineno, cleaned))
    return segments


def _validate_ctxproof_segment(
    tokens: list[str],
    root_spec: _CliCommandSpec,
) -> list[str]:
    """Validate one ``ctxproof ...`` invocation and return error descriptions."""

    errors: list[str] = []
    spec = root_spec
    cmd_parts = ["ctxproof"]
    expect_value = False
    idx = 0
    while idx < len(tokens):
        tok = _clean_code_token(tokens[idx])
        idx += 1
        if not tok:
            continue
        if expect_value:
            expect_value = False
            continue
        if _is_placeholder_token(tok):
            continue
        if tok.startswith("-"):
            opt = tok.split("=", 1)[0]
            if opt not in spec.options:
                errors.append(
                    f"nonexistent ctxproof flag '{opt}' for '{' '.join(cmd_parts)}'"
                )
            elif "=" not in tok and opt in spec.arg_options:
                expect_value = True
            continue
        if spec.subcommands:
            if tok in spec.subcommands:
                spec = spec.subcommands[tok]
                cmd_parts.append(tok)
            else:
                errors.append(
                    f"nonexistent ctxproof subcommand '{tok}' in '{' '.join(cmd_parts)} {tok}'"
                )
                break
        # Positional argument after a leaf subcommand (e.g. rule_id or path): ignore.
    return errors


_NPM_RUN_RE = re.compile(
    r"^(?:env\s+)?(?P<runner>npm|pnpm|yarn|bun)\s+(?:run-script|run)\s+(?P<rest>.+)$"
)
_PY_RUN_RE = re.compile(
    r"^(?:env\s+)?(?P<runner>poetry|pdm|uv|hatch)\s+run\s+(?P<rest>.+)$"
)


def _first_non_flag_token(rest: str) -> str | None:
    expect_val = False
    for raw in rest.split():
        tok = _clean_code_token(raw)
        if not tok:
            continue
        if expect_val:
            expect_val = False
            continue
        if tok in {"-p", "--package", "--python", "--with", "--directory", "-C"}:
            expect_val = True
            continue
        if tok.startswith("-"):
            continue
        return tok
    return None


def _check_cli_flags_and_scripts(
    rel: str,
    text: str,
    lines: list[str],
    *,
    has_pkg_json: bool,
    npm_scripts: frozenset[str],
    has_pyproject: bool,
    pyproject_scripts: frozenset[str],
    pyproject_deps: frozenset[str],
    repo_file_set: frozenset[str],
    extra_secrets: tuple[str, ...],
) -> list[InstructionFinding]:
    findings: list[InstructionFinding] = []
    seen: set[tuple[int, str]] = set()
    root_spec = _ctxproof_cli_spec()

    def _emit(lineno: int, message: str) -> None:
        key = (lineno, message)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                "INS004",
                file=rel,
                line=lineno,
                message=message,
                extra_secrets=extra_secrets,
            )
        )

    for lineno, segment in _extract_command_segments(rel, text, lines):
        raw_tokens = segment.split()
        if not raw_tokens:
            continue
        clean_tokens = [_clean_code_token(t) for t in raw_tokens if _clean_code_token(t)]
        if not clean_tokens:
            continue

        # Strip optional leading `env`
        if clean_tokens[0] == "env" and len(clean_tokens) > 1:
            clean_tokens = clean_tokens[1:]

        ctx_args: list[str] | None = None
        if clean_tokens[0] == "ctxproof":
            ctx_args = clean_tokens[1:]
        elif (
            len(clean_tokens) >= 3
            and PurePosixPath(posix(clean_tokens[0])).name.lower() in {"python", "python3", "py"}
            and clean_tokens[1] == "-m"
            and clean_tokens[2] == "ctxproof"
        ):
            ctx_args = clean_tokens[3:]
        if ctx_args is not None:
            for err_msg in _validate_ctxproof_segment(ctx_args, root_spec):
                _emit(lineno, err_msg)
            continue

        npm_match = _NPM_RUN_RE.match(segment)
        if npm_match is not None:
            script_name = _first_non_flag_token(npm_match.group("rest"))
            if script_name and not _is_placeholder_token(script_name):
                if not has_pkg_json:
                    _emit(
                        lineno,
                        f"'{npm_match.group('runner')} run {script_name}' referenced, but no package.json defines script '{script_name}'",
                    )
                elif script_name not in npm_scripts:
                    _emit(
                        lineno,
                        f"nonexistent npm/package script '{script_name}' (not in package.json scripts)",
                    )
            continue

        py_match = _PY_RUN_RE.match(segment)
        if py_match is not None and has_pyproject:
            cmd_name = _first_non_flag_token(py_match.group("rest"))
            if (
                cmd_name
                and not _is_placeholder_token(cmd_name)
                and "/" not in cmd_name
                and "\\" not in cmd_name
                and suffix(cmd_name) not in _SCRIPT_EXTENSIONS
            ):
                normalized = cmd_name.lower().replace("_", "-")
                if (
                    cmd_name not in pyproject_scripts
                    and cmd_name.lower() not in _STANDARD_PYTHON_TOOLS
                    and normalized not in pyproject_deps
                    and cmd_name not in repo_file_set
                ):
                    _emit(
                        lineno,
                        f"nonexistent pyproject/tool script '{cmd_name}' referenced via '{py_match.group('runner')} run'",
                    )

    return findings


# --------------------------------------------------------------------------- INS005


_CATEGORY_DIRECTIVES: tuple[
    tuple[str, tuple[tuple[str, tuple[re.Pattern[str], ...]], ...]], ...
] = (
    (
        "Python test runner",
        (
            (
                "pytest",
                (
                    re.compile(r"(?i)\bpython(?:\d+(?:\.\d+)?)?\s+-m\s+pytest\b"),
                    re.compile(r"(?i)\bpytest\b"),
                ),
            ),
            (
                "unittest",
                (
                    re.compile(r"(?i)\bpython(?:\d+(?:\.\d+)?)?\s+-m\s+unittest\b"),
                    re.compile(r"(?i)\bunittest\b"),
                ),
            ),
        ),
    ),
    (
        "Python package manager",
        (
            (
                "uv",
                (
                    re.compile(r"(?i)\buv\s+(?:sync|add|remove|run|pip|venv|lock|init|tool)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?uv`?\b"),
                ),
            ),
            (
                "poetry",
                (
                    re.compile(r"(?i)\bpoetry\s+(?:install|add|remove|run|update|lock|sync)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?poetry`?\b"),
                ),
            ),
            (
                "pdm",
                (
                    re.compile(r"(?i)\bpdm\s+(?:install|add|remove|run|sync)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?pdm`?\b"),
                ),
            ),
            (
                "pipenv",
                (
                    re.compile(r"(?i)\bpipenv\s+(?:install|run|sync)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?pipenv`?\b"),
                ),
            ),
            (
                "pip",
                (
                    re.compile(r"(?i)(?<!\buv\s)\bpip3?\s+(?:install|uninstall|sync|freeze|wheel)\b"),
                    re.compile(r"(?i)(?<!\buv\s)\bpython(?:\d+(?:\.\d+)?)?\s+-m\s+pip\b"),
                    re.compile(r"(?i)(?<!\buv\s)\b(?:use|with|via|using|prefer)\s+`?pip3?`?\b"),
                ),
            ),
        ),
    ),
    (
        "JS/TS package manager",
        (
            (
                "npm",
                (
                    re.compile(r"(?i)(?<![a-z-])\bnpm\s+(?:test|t|run|install|ci|exec)\b"),
                    re.compile(r"(?i)(?<![a-z-])\b(?:use|with|via|using|prefer)\s+`?npm`?\b"),
                ),
            ),
            (
                "pnpm",
                (
                    re.compile(r"(?i)\bpnpm\s+(?:test|run|install|add|dlx|exec)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?pnpm`?\b"),
                ),
            ),
            (
                "yarn",
                (
                    re.compile(r"(?i)\byarn\s+(?:test|run|install|add|dlx)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?yarn`?\b"),
                ),
            ),
            (
                "bun",
                (
                    re.compile(r"(?i)\bbun\s+(?:test|run|install|add|x)\b"),
                    re.compile(r"(?i)\b(?:use|with|via|using|prefer)\s+`?bun`?\b"),
                ),
            ),
        ),
    ),
    (
        "JS/TS test framework",
        (
            ("vitest", (re.compile(r"(?i)\bvitest\b"),)),
            ("jest", (re.compile(r"(?i)\bjest\b"),)),
            ("mocha", (re.compile(r"(?i)\bmocha\b"),)),
        ),
    ),
)

_COMMAND_LIKE_CLAUSE_RE = re.compile(
    r"(?i)(?:`[^`]+`|\b(?:python(?:\d+(?:\.\d+)?)?\s+-m|(?:uv|poetry|pdm|pipenv|pip3?|npm|pnpm|yarn|bun)\s+\w+))"
)


def _split_directive_clauses(line: str) -> list[str]:
    return [part for part in re.split(r";\s*|\.\s+|\(\s*", line) if part.strip()]


def _analyze_file_directives(
    lines: list[str],
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]]:
    """Return ``(mandated, prohibited)`` maps: ``{category: {tool: first_line}}``."""

    mandated: dict[str, dict[str, int]] = {}
    prohibited: dict[str, dict[str, int]] = {}
    in_fence = False
    fence_char: str | None = None
    fence_len = 0

    for lineno, line in enumerate(lines, start=1):
        if in_fence:
            close = _FENCE_CLOSE_RE.match(line)
            if close and close.group(1)[0] == fence_char and len(close.group(1)) >= fence_len:
                in_fence = False
                fence_char = None
                fence_len = 0
                continue
        else:
            opening = _FENCE_OPEN_RE.match(line)
            if opening:
                in_fence = True
                fence_char = opening.group(1)[0]
                fence_len = len(opening.group(1))
                continue

        clauses = [line] if in_fence else _split_directive_clauses(line)
        for clause in clauses:
            is_directive = in_fence or bool(
                _MANDATE_CUE_RE.search(clause) or _COMMAND_LIKE_CLAUSE_RE.search(clause)
            )
            for category, tools in _CATEGORY_DIRECTIVES:
                pos_hits: list[tuple[str, int]] = []
                neg_hits: list[str] = []
                for tool_name, patterns in tools:
                    matched_pos: int | None = None
                    for pat in patterns:
                        m = pat.search(clause)
                        if m is not None:
                            matched_pos = m.start()
                            break
                    if matched_pos is None:
                        continue
                    # If clause mentions `uv pip ...`, suppress the `pip` match safely.
                    if tool_name == "pip" and re.search(r"(?i)\buv\s+pip\b", clause):
                        continue
                    if _is_negated_in_clause(clause, matched_pos):
                        neg_hits.append(tool_name)
                    elif is_directive:
                        pos_hits.append((tool_name, matched_pos))

                for neg_tool in neg_hits:
                    prohibited.setdefault(category, {}).setdefault(neg_tool, lineno)
                # Only treat positive hits as an exclusive mandate when the clause doesn't
                # neutrally allow multiple alternatives (e.g. "supports pytest and unittest").
                if len(pos_hits) == 1:
                    tool_name, _ = pos_hits[0]
                    mandated.setdefault(category, {}).setdefault(tool_name, lineno)

    return mandated, prohibited


def _check_contradictions(
    file_lines: dict[str, list[str]],
    extra_secrets: tuple[str, ...],
) -> list[InstructionFinding]:
    if len(file_lines) < 2:
        return []

    ordered_files = sorted(file_lines)
    per_file = {rel: _analyze_file_directives(file_lines[rel]) for rel in ordered_files}
    findings: list[InstructionFinding] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for category, _ in _CATEGORY_DIRECTIVES:
        # 1. Mutually exclusive positive mandates across different files.
        exclusive: list[tuple[str, str, int]] = []
        for rel in ordered_files:
            mandated = per_file[rel][0].get(category, {})
            if len(mandated) == 1:
                tool_name, lineno = next(iter(mandated.items()))
                exclusive.append((rel, tool_name, lineno))

        if len({tool for _, tool, _ in exclusive}) >= 2:
            anchor_file, anchor_tool, anchor_line = exclusive[0]
            for other_file, other_tool, other_line in exclusive[1:]:
                if other_tool == anchor_tool:
                    continue
                pair_key = (category, anchor_file, other_file)
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)
                findings.append(
                    _make_finding(
                        "INS005",
                        file=other_file,
                        line=other_line,
                        message=(
                            f"contradictory {category} directive: '{anchor_file}' (line {anchor_line}) "
                            f"specifies '{anchor_tool}' while '{other_file}' (line {other_line}) "
                            f"specifies '{other_tool}'"
                        ),
                        extra_secrets=extra_secrets,
                    )
                )

        # 2. Direct positive-vs-negative polarity contradictions for the same tool.
        for file_a in ordered_files:
            mandated_a = per_file[file_a][0].get(category, {})
            for tool_name, line_a in mandated_a.items():
                for file_b in ordered_files:
                    if file_b == file_a:
                        continue
                    prohibited_b = per_file[file_b][1].get(category, {})
                    if tool_name not in prohibited_b:
                        continue
                    pair_key = (category, min(file_a, file_b), max(file_a, file_b))
                    if pair_key in seen_pairs:
                        continue
                    seen_pairs.add(pair_key)
                    line_b = prohibited_b[tool_name]
                    findings.append(
                        _make_finding(
                            "INS005",
                            file=file_b,
                            line=line_b,
                            message=(
                                f"contradictory {category} directive: '{file_a}' (line {line_a}) "
                                f"mandates '{tool_name}' while '{file_b}' (line {line_b}) prohibits it"
                            ),
                            extra_secrets=extra_secrets,
                        )
                    )

    return findings


# --------------------------------------------------------------------------- validation API


def _estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


def validate_instructions(
    root: Path,
    *,
    config: Config | None = None,
    fail_on: str = "error",
    max_tokens_warning: int = 3000,
) -> InstructionReport:
    """Validate all safely discovered instruction/config files in ``root``."""

    resolved_fail_on = validate_fail_on(fail_on)
    if isinstance(max_tokens_warning, bool) or max_tokens_warning < 1:
        raise ValueError("max_tokens_warning must be a positive integer")

    budget = DEFAULT_BUDGET
    repo_files, is_git_repo = _collect_repo_files(root, max_files=budget.max_files)
    repo_file_set = frozenset(posix(p) for p in repo_files)
    repo_dirs = _build_repo_dirs(repo_files)
    instruction_files = _discover_from_files(root, repo_files, config=config)
    ignored = set(config.ignore) if config is not None else set()

    extra_secrets = tuple(secret_values_from_env())
    has_pkg_json, npm_scripts = _load_npm_scripts(root, repo_files)
    has_pyproject, pyproject_scripts, pyproject_deps = _load_pyproject_scripts(root, repo_files)

    scanned: list[str] = []
    file_lines: dict[str, list[str]] = {}
    findings: list[InstructionFinding] = []
    total_tokens = 0

    for rel in instruction_files:
        text = _read_text_file(root, rel, max_bytes=budget.max_file_bytes)
        if text is None:
            continue
        scanned.append(rel)
        lines = _split_lines(text)
        file_lines[rel] = lines

        tokens = _estimate_tokens(text)
        total_tokens += tokens

        if "INS001" not in ignored:
            findings.extend(_check_secrets(rel, lines, extra_secrets))
        if "INS002" not in ignored:
            findings.extend(_check_dangerous_directives(rel, lines, extra_secrets))
        if "INS003" not in ignored:
            findings.extend(
                _check_stale_paths(
                    root,
                    rel,
                    text,
                    lines,
                    repo_file_set=repo_file_set,
                    repo_dirs=repo_dirs,
                    is_git_repo=is_git_repo,
                    extra_secrets=extra_secrets,
                )
            )
        if "INS004" not in ignored:
            findings.extend(
                _check_cli_flags_and_scripts(
                    rel,
                    text,
                    lines,
                    has_pkg_json=has_pkg_json,
                    npm_scripts=npm_scripts,
                    has_pyproject=has_pyproject,
                    pyproject_scripts=pyproject_scripts,
                    pyproject_deps=pyproject_deps,
                    repo_file_set=repo_file_set,
                    extra_secrets=extra_secrets,
                )
            )
        if "INS006" not in ignored and tokens > max_tokens_warning:
            findings.append(
                _make_finding(
                    "INS006",
                    file=rel,
                    line=None,
                    message=(
                        f"instruction file is ~{tokens} tokens ({len(text)} chars), "
                        f"exceeding the {max_tokens_warning}-token warning threshold"
                    ),
                    extra_secrets=extra_secrets,
                )
            )

    if "INS005" not in ignored:
        findings.extend(_check_contradictions(file_lines, extra_secrets))

    unique = list(dict.fromkeys(findings))
    unique.sort(key=InstructionFinding.sort_key)

    counts = {
        "error": sum(1 for item in unique if item.severity == "error"),
        "warning": sum(1 for item in unique if item.severity == "warning"),
        "info": sum(1 for item in unique if item.severity == "info"),
    }

    if resolved_fail_on == "never":
        result = "pass"
    else:
        threshold = SEVERITY_ORDER[resolved_fail_on]
        failed = any(SEVERITY_ORDER[item.severity] >= threshold for item in unique)
        result = "fail" if failed else "pass"

    return InstructionReport(
        root=clean_inline(str(root)),
        files_scanned=tuple(scanned),
        total_tokens=total_tokens,
        findings=tuple(unique),
        counts=counts,
        result=result,
    )


# --------------------------------------------------------------------------- rendering


def _render_text(rep: InstructionReport) -> str:
    lines = [
        f"ctxproof v{__version__} \u00b7 agent instructions validation",
        "",
        f"  {'Root'.ljust(11)}{clean_inline(rep.root)}",
        f"  {'Files'.ljust(11)}{len(rep.files_scanned)}",
        f"  {'Tokens'.ljust(11)}~{rep.total_tokens}",
        "",
    ]
    if not rep.findings:
        lines.append("  No findings. All discovered instruction files passed.")
        lines.append("")
    else:
        for finding in rep.findings:
            badge = SEVERITY_LABEL[finding.severity].ljust(5)
            loc = clean_inline(finding.file)
            if finding.line is not None:
                loc = f"{loc}:{finding.line}"
            lines.append(f"  {badge}  {finding.id}  {clean_inline(finding.title)}")
            lines.append(f"    {loc}  {clean_inline(finding.message)}")
            lines.append(f"    fix  {clean_inline(finding.fix)}")
            lines.append("")
    lines.append(
        f"  Summary  {rep.counts['error']} error(s) \u00b7 "
        f"{rep.counts['warning']} warning(s) \u00b7 {rep.counts['info']} info"
    )
    lines.append(f"  Result   {'PASS' if rep.result == 'pass' else 'FAIL'}")
    return "\n".join(lines) + "\n"


def _render_markdown(rep: InstructionReport) -> str:
    result_label = "PASS" if rep.result == "pass" else "FAIL"
    lines = [
        "# ctxproof instructions report",
        "",
        f"**Result:** `{result_label}` \u00b7 **Files:** {len(rep.files_scanned)} "
        f"\u00b7 **Estimated tokens:** `~{rep.total_tokens}`",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Root | {_md_table_code(rep.root)} |",
        f"| Files scanned | {len(rep.files_scanned)} |",
        f"| Total tokens | ~{rep.total_tokens} |",
        (
            f"| Counts | {rep.counts['error']} error \u00b7 "
            f"{rep.counts['warning']} warning \u00b7 {rep.counts['info']} info |"
        ),
        "",
        "## Findings",
        "",
    ]
    if not rep.findings:
        lines.append("No findings. All discovered instruction files passed.")
        lines.append("")
    else:
        for idx, finding in enumerate(rep.findings, start=1):
            loc = (
                f"{clean_inline(finding.file)}:{finding.line}"
                if finding.line is not None
                else clean_inline(finding.file)
            )
            lines.extend(
                [
                    f"### {idx}. {clean_inline(finding.title)} (`{finding.id}`)",
                    "",
                    f"- **Severity:** `{finding.severity}`",
                    f"- **Location:** {_md_code(loc)}",
                    f"- **Detail:** {_md_text(finding.message)}",
                    f"- **Fix:** {_md_text(finding.fix)}",
                    "",
                ]
            )
    return "\n".join(lines).rstrip() + "\n"


def render_instructions_report(rep: InstructionReport, fmt: str = "text") -> str:
    """Render an :class:`InstructionReport` in ``text``, ``markdown``, or ``json`` format."""

    if fmt == "text":
        return _render_text(rep)
    if fmt == "markdown":
        return _render_markdown(rep)
    if fmt == "json":
        return json.dumps(rep.to_dict(), indent=2, ensure_ascii=False) + "\n"
    raise ValueError(f"unknown instructions report format: {fmt}")
