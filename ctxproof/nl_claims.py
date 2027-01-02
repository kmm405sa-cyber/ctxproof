"""Deterministic offline natural-language claim extraction and verification.

Parses natural-language PR descriptions, bullet lists, and task summaries into
structured :mod:`ctxproof.agent` claims without network calls or external models.
Subjective or unmeasurable prose and rejected unsafe paths are preserved
explicitly as ``UNVERIFIABLE`` claims rather than silently omitted or passed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import __version__
from .agent import (
    AGENT_SCHEMA_VERSION,
    ClaimResult,
    VerificationResult,
    parse_contract,
    verify_contract,
)
from .budgets import ResourceLimitError
from .config import Config
from .execsec import ExecutionPolicy, ExecutionSecurityError, validate_command
from .paths import has_unsafe_path_shape, is_doc_path, posix, repo_path
from .policy import TrustedPolicy
from .render import _md_table_code, _md_text
from .scanner import scan
from .textsafe import clean_inline

MAX_NL_INPUT_BYTES = 256 * 1024
NL_CLAIM_SCHEMA_VERSION = 1

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)]|•)\s+(?:\[[ xX]\]\s+)?")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*)$")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
_URL_RE = re.compile(r"^(?:https?|ftp|mailto|file|ssh|git)://|^mailto:", re.IGNORECASE)
_SHELL_META_RE = re.compile(r"[;&|`$><()]")

_WINDOWS_RESERVED_STEMS: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_COMMON_PATH_EXTS: frozenset[str] = frozenset(
    {
        "py",
        "pyi",
        "pyw",
        "js",
        "mjs",
        "cjs",
        "jsx",
        "ts",
        "mts",
        "cts",
        "tsx",
        "go",
        "rs",
        "java",
        "kt",
        "kts",
        "c",
        "h",
        "cc",
        "cpp",
        "cxx",
        "hpp",
        "cs",
        "rb",
        "php",
        "sh",
        "bash",
        "zsh",
        "ps1",
        "psm1",
        "lua",
        "luau",
        "sql",
        "md",
        "markdown",
        "mdx",
        "rst",
        "txt",
        "toml",
        "json",
        "yaml",
        "yml",
        "ini",
        "cfg",
        "conf",
        "xml",
        "html",
        "css",
        "scss",
        "lock",
        "env",
        "bak",
        "log",
        "csv",
        "vue",
        "svelte",
        "dart",
        "swift",
        "scala",
        "exe",
    }
)

_SPECIAL_FILENAMES: frozenset[str] = frozenset(
    {
        "README",
        "LICENSE",
        "CHANGELOG",
        "Makefile",
        "Dockerfile",
        "Pipfile",
        "Gemfile",
        "Procfile",
    }
)

_ABBREV_STOPWORDS: frozenset[str] = frozenset(
    {
        "e.g",
        "i.e",
        "etc",
        "vs",
        "mr",
        "ms",
        "dr",
        "st",
        "fig",
        "no",
    }
)

_NON_SYMBOL_WORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "the",
        "new",
        "old",
        "some",
        "more",
        "all",
        "any",
        "unit",
        "test",
        "tests",
        "code",
        "logic",
        "check",
        "checks",
        "support",
        "handling",
        "docs",
        "documentation",
        "comment",
        "comments",
        "logging",
        "error",
        "errors",
        "validation",
        "feature",
        "features",
        "bug",
        "bugs",
        "fix",
        "fixes",
        "file",
        "files",
        "module",
        "modules",
        "changes",
        "change",
        "lines",
        "line",
        "helpers",
        "functions",
        "methods",
        "classes",
        "symbols",
        "details",
        "notes",
        "section",
        "sections",
        "entries",
        "entry",
        "items",
        "item",
    }
)

# Clause starters used to split compound sentences like "Updated A and created B"
# without breaking "Updated A and B".
_CLAUSE_STARTERS: tuple[str, ...] = (
    "did not",
    "didn't",
    "do not",
    "never",
    "left",
    "kept",
    "no security",
    "no hardcoded",
    "no secrets",
    "no credentials",
    "no findings",
    "no errors",
    "no warnings",
    "no issues",
    "no changes",
    "no bugs",
    "zero security",
    "zero findings",
    "zero bugs",
    "updated",
    "update",
    "updates",
    "modified",
    "modify",
    "modifies",
    "edited",
    "edit",
    "edits",
    "changed",
    "change",
    "changes",
    "created",
    "create",
    "creates",
    "added",
    "add",
    "adds",
    "defined",
    "define",
    "defines",
    "implemented",
    "implement",
    "implements",
    "introduced",
    "introduce",
    "wrote",
    "removed",
    "remove",
    "removes",
    "deleted",
    "delete",
    "deletes",
    "dropped",
    "drop",
    "drops",
    "renamed",
    "rename",
    "moved",
    "move",
    "refactored",
    "refactor",
    "fixed",
    "fix",
    "patched",
    "patch",
    "ran",
    "run",
    "executed",
    "execute",
    "all tests",
    "tests",
    "test suite",
    "unit tests",
    "pytest",
    "unittest",
    "improved",
    "better",
    "faster",
    "cleaner",
    "works",
    "everything works",
    "looks good",
    "more readable",
    "more maintainable",
    "production ready",
    "ready to ship",
    "bug free",
    "bug-free",
    "maintained",
    "preserved",
)

_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\s*;\s*|\s+(?:and|but)\s+|,\s*(?:and\s+)?)(?=(?:"
    + "|".join(re.escape(item) for item in sorted(_CLAUSE_STARTERS, key=len, reverse=True))
    + r")\b)",
    re.IGNORECASE,
)

# Negative file-touch patterns (checked before positive file-change patterns).
_NEG_VERB_RE = re.compile(
    r"\b(?:did\s+not|didn't|do\s+not|never|avoided|without)\s+"
    r"(?:touch|touching|modify|modifying|edit|editing|change|changing|update|updating|alter|altering)\b\s+(?P<rest>.+)$",
    re.IGNORECASE,
)
_LEFT_UNCHANGED_RE = re.compile(
    r"\b(?:left|kept|leave|keep)\s+(?P<rest>.+?)\s+(?:unchanged|untouched|intact|as[\s-]+is)\b",
    re.IGNORECASE,
)
_SUBJECT_UNCHANGED_RE = re.compile(
    r"^(?P<rest>.+?)\s+(?:was|were|is|are|remains?|stayed?)\s+"
    r"(?:not\s+(?:modified|touched|changed|edited|updated|altered)|unchanged|untouched)\b",
    re.IGNORECASE,
)
_NO_CHANGES_TO_RE = re.compile(
    r"\bno\s+(?:changes?|modifications?|edits?|updates?)\s+(?:to|in|made\s+to)\s+(?P<rest>.+)$",
    re.IGNORECASE,
)

# Symbol add/remove/signature patterns.
_SYMBOL_KEYWORD_PREFIX = (
    r"(?:(?:async\s+)?(?:function|func|def|method|class|interface|struct|enum|type|trait|"
    r"constant|variable|symbol|helper)s?\s+)?"
)
_SYM_ADD_RE = re.compile(
    r"\b(?:added|add|adds|defined|define|defines|created|create|creates|"
    r"implemented|implement|implements|introduced|introduce|exposed|expose|"
    r"exported|export|exports)\s+"
    + _SYMBOL_KEYWORD_PREFIX
    + r"(?P<syms>.+?)\s+(?:in|to|inside|within|into)\s+(?P<path>\S+)(?:\s|$)",
    re.IGNORECASE,
)
_SYM_REMOVE_RE = re.compile(
    r"\b(?:removed|remove|removes|deleted|delete|deletes|dropped|drop|drops)\s+"
    + _SYMBOL_KEYWORD_PREFIX
    + r"(?P<syms>.+?)\s+(?:in|from|inside|within|of)\s+(?P<path>\S+)(?:\s|$)",
    re.IGNORECASE,
)
_SYM_RENAME_RE = re.compile(
    r"\b(?:renamed|rename)\s+"
    + _SYMBOL_KEYWORD_PREFIX
    + r"(?P<old>[`'\"]?[A-Za-z_][A-Za-z0-9_.]*(?:\(\))?[`'\"]?)\s+to\s+"
    r"(?P<new>[`'\"]?[A-Za-z_][A-Za-z0-9_.]*(?:\(\))?[`'\"]?)\s+"
    r"(?:in|inside|within|of)\s+(?P<path>\S+)",
    re.IGNORECASE,
)
_SYM_SIG_RE = re.compile(
    r"\b(?:changed|updated|modified)\s+(?:the\s+)?signature\s+(?:of\s+)?"
    + _SYMBOL_KEYWORD_PREFIX
    + r"(?P<sym>[`'\"]?[A-Za-z_][A-Za-z0-9_.]*(?:\(\))?[`'\"]?)\s+"
    r"(?:in|of|from)\s+(?P<path>\S+)",
    re.IGNORECASE,
)
_API_COMPAT_RE = re.compile(
    r"\b(?:maintained|preserved|kept)\s+(?:backward|public)?\s*(?:api\s+)?compatibility\s+(?:in|for|of)\s+(?P<path>\S+)",
    re.IGNORECASE,
)

# Dependency & config patterns.
_DEP_CHANGE_RE = re.compile(
    r"\b(?:added|updated|upgraded|changed|removed|bumped)\s+(?:dependency|package)\s+"
    r"(?P<pkg>[`'\"]?[A-Za-z0-9_.-]+[`'\"]?)\s+(?:in|to|from)\s+(?P<path>\S+)",
    re.IGNORECASE,
)
_CFG_CHANGE_RE = re.compile(
    r"\b(?:updated|changed|set|modified)\s+(?:config(?:uration)?\s+)?key\s+"
    r"(?P<key>[`'\"]?[A-Za-z0-9_.-]+[`'\"]?)\s+(?:in|of)\s+(?P<path>\S+)",
    re.IGNORECASE,
)

# Security / scan clean patterns (excluding subjective "no bugs").
_NO_FINDINGS_WARNING_RE = re.compile(
    r"\b(?:no|zero)\s+(?:new\s+)?warnings?\b",
    re.IGNORECASE,
)
_NO_FINDINGS_INFO_RE = re.compile(
    r"\b(?:no|zero)\s+info\s+findings?\b",
    re.IGNORECASE,
)
_NO_FINDINGS_ERROR_RE = re.compile(
    r"\b(?:(?:no|zero|without\s+any|free\s+of)\s+"
    r"(?:new\s+|blocking\s+|known\s+)?(?:security\s+(?:issues?|findings?|vulnerabilities|flaws?)|"
    r"hardcoded\s+secrets?|leaked\s+secrets?|secrets?|credentials?|findings?|errors?|issues?)|"
    r"clean\s+(?:security\s+)?scan|security\s+scan\s+(?:is\s+)?(?:clean|passed|clear)|"
    r"passes?\s+all\s+ctxproof\s+checks)\b",
    re.IGNORECASE,
)

# Test patterns.
_RAN_PYTHON_TEST_RE = re.compile(
    r"\b(?:ran|run|executed|execute|passing|passed)?\s*"
    r"(?P<exe>python(?:\d+(?:\.\d+)*)?(?:\.exe)?|py(?:\.exe)?)\s+-m\s+"
    r"(?P<mod>pytest|unittest)\b(?P<args>[^\n]*)",
    re.IGNORECASE,
)
_RAN_TOOL_TEST_RE = re.compile(
    r"\b(?:ran|run|executed|execute)?\s*"
    r"(?P<tool>pytest(?:\.exe)?|unittest)\b(?P<args>[^\n]*)",
    re.IGNORECASE,
)
_RAN_ALT_RUNNER_RE = re.compile(
    r"\b(?:ran|run|executed|execute)?\s*(?P<cmd>(?:npm|pnpm|yarn)\s+test|cargo\s+test|go\s+test)\b(?P<args>[^\n]*)",
    re.IGNORECASE,
)
_GENERIC_TEST_PASS_RE = re.compile(
    r"\b(?:all\s+(?:unit\s+|integration\s+)?)?(?:tests?|test\s+suite|unit\s+tests?)\s+"
    r"(?:pass|passes|passed|succeeded|succeed|are\s+passing|is\s+passing|green)\b|"
    r"\bpassing\s+(?:all\s+)?(?:unit\s+)?tests\b",
    re.IGNORECASE,
)

# Documentation patterns.
_DOCS_GENERIC_RE = re.compile(
    r"\b(?:updated|update|updates|edited|edit|modified|modify|added|refreshed)\s+"
    r"(?:the\s+)?(?:documentation|docs|readme)\b|"
    r"\b(?:documentation|docs)\s+(?:was|were|is|are|has\s+been|have\s+been)?\s*updated\b",
    re.IGNORECASE,
)

# File rename/remove/create/modify patterns.
_RENAME_FILE_RE = re.compile(
    r"\b(?:renamed|rename|moved|move)\s+(?P<old>\S+)\s+(?:to|into)\s+(?P<new>\S+)",
    re.IGNORECASE,
)
_FILE_REMOVE_RE = re.compile(
    r"\b(?:removed|remove|removes|deleted|delete|deletes|dropped|drop|drops)\b\s+(?P<rest>.+)$",
    re.IGNORECASE,
)
_FILE_CREATE_RE = re.compile(
    r"\b(?:created|create|creates|added|add|adds|wrote|write|new\s+file)\b\s+(?P<rest>.+)$",
    re.IGNORECASE,
)
_FILE_CHANGE_RE = re.compile(
    r"\b(?:modified|modify|modifies|updated|update|updates|edited|edit|edits|"
    r"changed|change|changes|refactored|refactor|fixed|fix|patched|patch|rewrote)\b\s+(?P<rest>.+)$",
    re.IGNORECASE,
)
_PASSIVE_FILE_CHANGE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?:was|were|has\s+been|have\s+been)\s+"
    r"(?:modified|updated|edited|changed|refactored|fixed|patched)\b",
    re.IGNORECASE,
)
_PASSIVE_FILE_CREATE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?:was|were|has\s+been|have\s+been)\s+(?:created|added)\b",
    re.IGNORECASE,
)
_PASSIVE_FILE_REMOVE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?:was|were|has\s+been|have\s+been)\s+(?:removed|deleted|dropped)\b",
    re.IGNORECASE,
)

# Subjective / unmeasurable patterns.
_SUBJECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:improved|better|more|cleaner|enhanced|simpler|easier|higher)\s+"
        r"(?:readability|performance|architecture|design|structure|code\s+quality|quality|"
        r"maintainability|ergonomics|usability|reliability|stability|clarity|ux|dx|error\s+handling)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:faster|cleaner|more\s+(?:readable|performant|maintainable|modular|reliable|robust|idiomatic|concise)|"
        r"easier\s+to\s+(?:read|maintain|understand|use))\b(?:\s+(?:performance|code|architecture|design|execution|implementation|logic))?",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:works\s+(?:great|well|fine|perfectly|as\s+expected)|everything\s+works|"
        r"looks\s+good|production[\s-]+ready|ready\s+(?:to\s+ship|for\s+review|for\s+merge)|"
        r"bug[\s-]+free|no\s+bugs|zero\s+bugs|handles\s+all\s+edge\s+cases|"
        r"rock[\s-]+solid|100%\s+working|high\s+quality|follows\s+best\s+practices|"
        r"simplified\s+logic|optimized\s+(?:performance|speed|memory))\b",
        re.IGNORECASE,
    ),
)

_STATUS_BADGE = {
    "VERIFIED": "PASS",
    "FAILED": "FAIL",
    "INCONCLUSIVE": "UNKN",
    "UNVERIFIABLE": "UNKN",
}


class NLClaimError(ResourceLimitError, ValueError):
    """Raised when natural-language claim input violates size or type bounds."""


@dataclass(frozen=True)
class ExtractedClaim:
    """Single claim deterministically extracted from natural-language text."""

    id: str
    statement: str
    kind: str
    params: dict[str, object]
    confidence: str
    verifiable: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "statement": self.statement,
            "kind": self.kind,
            "params": _copy_json_dict(self.params),
            "confidence": self.confidence,
            "verifiable": self.verifiable,
        }


@dataclass(frozen=True)
class NLVerificationResult:
    """Verification report produced from natural-language completion claims."""

    task_summary: str
    extracted_count: int
    verifiable_count: int
    unverifiable_count: int
    verdict: str
    status: str
    claims: tuple[dict[str, object], ...]
    generated_contract_toml: str

    def to_dict(self) -> dict[str, object]:
        return {
            "task_summary": self.task_summary,
            "extracted_count": self.extracted_count,
            "verifiable_count": self.verifiable_count,
            "unverifiable_count": self.unverifiable_count,
            "verdict": self.verdict,
            "status": self.status,
            "claims": [_copy_json_dict(item) for item in self.claims],
            "generated_contract_toml": self.generated_contract_toml,
        }


def _copy_json_dict(data: dict[str, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in data.items():
        if isinstance(val, list):
            out[key] = list(val)
        elif isinstance(val, dict):
            out[key] = _copy_json_dict(val)
        else:
            out[key] = val
    return out


def _strip_wrapping_markup(token: str) -> str:
    cleaned = token.strip()
    # Strip trailing sentence punctuation first without harming extensions or globs.
    while cleaned and cleaned[-1] in ",.;:!?":
        cleaned = cleaned[:-1]
    for left, right in (("**", "**"), ("__", "__"), ("`", "`"), ('"', '"'), ("'", "'"), ("(", ")"), ("[", "]")):
        if len(cleaned) >= len(left) + len(right) and cleaned.startswith(left) and cleaned.endswith(right):
            cleaned = cleaned[len(left) : -len(right)]
    cleaned = cleaned.strip("`'\"").rstrip(",.;:!?")
    return cleaned


def _unwrap_md_links(clause: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        target = match.group(2).strip()
        if _URL_RE.match(target):
            return match.group(1) or target
        return target

    return _MD_LINK_RE.sub(_replace, clause)


def _looks_like_path_token(raw_token: str, *, allow_reserved_bare: bool = False) -> bool:
    token = _strip_wrapping_markup(raw_token)
    if not token or _URL_RE.match(token):
        return False
    lower = token.lower()
    if lower.rstrip(".") in _ABBREV_STOPWORDS:
        return False
    if allow_reserved_bare and token.upper() in _WINDOWS_RESERVED_STEMS:
        return True
    if token.startswith(("/", "~/", "\\\\", "\\", "./", "../")):
        return True
    if "/" in token or "\\" in token:
        return True
    if len(token) >= 3 and token[1] == ":" and token[0].isalpha():
        return True
    if any(ch in token for ch in "*?["):
        return "." in token or "/" in token or "\\" in token
    if token in _SPECIAL_FILENAMES:
        return True
    if "." in token:
        stem, _, ext = token.rpartition(".")
        if stem and ext and ext.lower() in _COMMON_PATH_EXTS:
            return True
        if stem and ext and 1 <= len(ext) <= 6 and ext.isalnum() and not stem.isdigit():
            # Avoid matching version numbers like v2.3.0
            if not re.match(r"^v?\d+(?:\.\d+)+$", token, re.IGNORECASE):
                return True
    return False


def _validate_extracted_path(raw_path: str, *, allow_glob: bool) -> tuple[str | None, str | None]:
    """Validate and normalize an extracted path, returning (normalized, error_reason)."""

    candidate = clean_inline(_strip_wrapping_markup(raw_path))
    if not candidate:
        return None, "empty path"
    if len(candidate) > 512:
        return None, "path exceeds 512 character limit"
    if "\0" in raw_path or _URL_RE.match(candidate):
        return None, "invalid or URL path"
    if candidate.startswith(("/", "//", "\\\\", "\\", "~")):
        return None, f"path '{candidate}' must be relative to the repository"
    if re.match(r"^[A-Za-z]:", candidate):
        return None, f"drive-qualified path '{candidate}' is outside repository scope"

    normalized = posix(candidate)
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or has_unsafe_path_shape(normalized):
        return None, f"path '{candidate}' contains unsafe traversal or reserved name"
    pure = PurePosixPath(normalized)
    if not pure.parts or pure.is_absolute() or ":" in pure.parts[0]:
        return None, f"path '{candidate}' must be relative to the repository"
    if any(part in {"..", ""} for part in pure.parts):
        return None, f"path '{candidate}' must not contain '..'"
    if not allow_glob and any(ch in normalized for ch in "*?["):
        return None, f"path '{candidate}' must be a literal path (no glob characters)"
    return pure.as_posix(), None


def _extract_path_candidates(text: str, *, allow_reserved_bare: bool = False) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for raw in text.split():
        if _looks_like_path_token(raw, allow_reserved_bare=allow_reserved_bare):
            cleaned = _strip_wrapping_markup(raw)
            if cleaned not in seen:
                seen.add(cleaned)
                paths.append(cleaned)
    return paths


def _split_symbol_list(raw_syms: str) -> list[str]:
    cleaned = re.sub(r"\band\b", ",", raw_syms, flags=re.IGNORECASE)
    symbols: list[str] = []
    for part in cleaned.split(","):
        sym = _strip_wrapping_markup(part).strip()
        if sym.endswith("()"):
            sym = sym[:-2]
        if sym:
            symbols.append(sym)
    return symbols


def _looks_like_symbol(sym: str, *, was_explicit: bool) -> bool:
    if not sym or not _SYMBOL_RE.match(sym):
        return False
    low = sym.lower()
    if low in _NON_SYMBOL_WORDS:
        return False
    if was_explicit:
        return True
    has_underscore = "_" in sym
    has_camel = any(ch.isupper() for ch in sym[1:]) and any(ch.islower() for ch in sym)
    is_upper_const = sym.isupper() and len(sym) >= 2
    return has_underscore or has_camel or is_upper_const


def _segment_text(text: str) -> list[str]:
    """Split Markdown lists and multi-sentence prose cleanly while skipping fenced blocks."""

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    units: list[str] = []
    paragraph_buf: list[str] = []
    in_fence = False

    def flush_paragraph() -> None:
        if paragraph_buf:
            joined = " ".join(part.strip() for part in paragraph_buf if part.strip())
            if joined:
                units.append(joined)
            paragraph_buf.clear()

    for raw_line in normalized.split("\n"):
        if _FENCE_RE.match(raw_line):
            flush_paragraph()
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        stripped = raw_line.strip()
        if not stripped:
            flush_paragraph()
            continue
        bullet_match = _LIST_PREFIX_RE.match(raw_line)
        if bullet_match:
            flush_paragraph()
            units.append(raw_line[bullet_match.end() :].strip())
            continue
        heading_match = _HEADING_RE.match(raw_line)
        if heading_match:
            flush_paragraph()
            heading_body = heading_match.group(1).strip()
            if heading_body and not heading_body.endswith(":") and len(heading_body.split()) >= 3:
                units.append(heading_body)
            continue
        if stripped.endswith(":") and len(stripped.split()) <= 5 and not _looks_like_path_token(stripped):
            flush_paragraph()
            continue
        if paragraph_buf and raw_line[:2].isspace() and units:
            # Indented continuation of previous bullet if buffer empty wasn't used.
            paragraph_buf.append(stripped)
        else:
            paragraph_buf.append(stripped)

    flush_paragraph()

    clauses: list[str] = []
    for unit in units:
        unwrapped = _unwrap_md_links(clean_inline(unit))
        # Split sentences carefully without breaking dotted filenames or versions.
        sentences = _split_sentences(unwrapped)
        for sentence in sentences:
            for sub in _CLAUSE_SPLIT_RE.split(sentence):
                piece = sub.strip(" \t,;.")
                if piece:
                    clauses.append(piece)
    return clauses


def _split_sentences(text: str) -> list[str]:
    """Split on sentence-ending punctuation without splitting filenames like README.md."""

    out: list[str] = []
    start = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ".!?":
            # Look ahead: sentence break only if end-of-text or whitespace followed by word/quote/bullet.
            nxt = i + 1
            if nxt >= n:
                seg = text[start:i].strip()
                if seg:
                    out.append(seg)
                start = n
                break
            if text[nxt].isspace():
                # Avoid splitting abbreviations like "e.g. foo" or "i.e. bar"
                before = text[max(0, i - 4) : i].lower().split()[-1] if text[start:i].strip() else ""
                if ch == "." and before in _ABBREV_STOPWORDS:
                    i += 1
                    continue
                seg = text[start:i].strip()
                if seg:
                    out.append(seg)
                j = nxt
                while j < n and text[j].isspace():
                    j += 1
                start = j
                i = j
                continue
        i += 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def _make_claim(
    claims: list[ExtractedClaim],
    *,
    statement: str,
    kind: str,
    params: dict[str, object],
    confidence: str,
    verifiable: bool,
) -> None:
    clean_stmt = clean_inline(statement)[:500] or kind
    claim = ExtractedClaim(
        id=f"C{len(claims) + 1}",
        statement=clean_stmt,
        kind=kind,
        params=params,
        confidence=confidence,
        verifiable=verifiable,
    )
    claims.append(claim)


def _append_invalid_path(
    claims: list[ExtractedClaim],
    *,
    statement: str,
    intended_kind: str,
    raw_path: str,
    reason: str,
) -> None:
    _make_claim(
        claims,
        statement=statement,
        kind="invalid_path",
        params={"intended_kind": intended_kind, "path": raw_path, "reason": reason},
        confidence="low",
        verifiable=False,
    )


def _parse_test_command(tool_tokens: list[str], raw_args: str, statement: str) -> tuple[str, dict[str, object], str, bool]:
    """Parse safe test command arguments, neutralizing shell injection."""

    # Truncate at any shell control operators so injected commands never enter argv.
    safe_tail = re.split(r"\s*(?:&&|\|\||[;|><])\s*", raw_args, maxsplit=1)[0]
    cmd = list(tool_tokens)
    for raw_tok in safe_tail.split():
        tok = _strip_wrapping_markup(raw_tok)
        if not tok:
            continue
        if _SHELL_META_RE.search(tok):
            break
        if tok.startswith("-"):
            if re.match(r"^-[A-Za-z0-9_=-]{1,32}$", tok):
                cmd.append(tok)
            continue
        if _looks_like_path_token(tok):
            # Allow `go test ./...` style package patterns cleanly when not escaping.
            if tok == "./...":
                cmd.append(tok)
                continue
            valid_path, err = _validate_extracted_path(tok, allow_glob=True)
            if valid_path is None:
                return (
                    "invalid_path",
                    {"intended_kind": "test_passes", "path": tok, "reason": err or "invalid path"},
                    "low",
                    False,
                )
            cmd.append(valid_path)
            continue
        # Stop on prose words like "and", "passes", "with", "cleanly".
        if tok.lower() in {"pass", "passes", "passed", "successfully", "cleanly", "ok", "and", "with", "without"}:
            break
    return "test_passes", {"command": cmd}, "high", True


def _emit_path_claims(
    claims: list[ExtractedClaim],
    *,
    clause: str,
    candidates: list[str],
    kind: str,
    allow_glob: bool,
    confidence: str = "high",
    map_doc_to_docs_updated: bool = False,
) -> None:
    for raw_path in candidates:
        valid, err = _validate_extracted_path(raw_path, allow_glob=allow_glob)
        if valid is None:
            _append_invalid_path(
                claims,
                statement=clause,
                intended_kind=kind,
                raw_path=raw_path,
                reason=err or "invalid path",
            )
            continue
        resolved_kind = "docs_updated" if (map_doc_to_docs_updated and is_doc_path(valid)) else kind
        _make_claim(
            claims,
            statement=clause,
            kind=resolved_kind,
            params={"path": valid},
            confidence=confidence,
            verifiable=True,
        )


def _extract_subjective_from_clause(clause: str, claims: list[ExtractedClaim]) -> bool:
    matched = False
    seen_spans: set[str] = set()
    for pat in _SUBJECTIVE_PATTERNS:
        for m in pat.finditer(clause):
            phrase = clean_inline(m.group(0))
            key = phrase.lower()
            if key in seen_spans:
                continue
            seen_spans.add(key)
            _make_claim(
                claims,
                statement=clause if len(clause.split()) <= 10 else phrase,
                kind="subjective",
                params={"phrase": phrase, "reason": "subjective or unmeasurable claim"},
                confidence="low",
                verifiable=False,
            )
            matched = True
    return matched


def _extract_from_clause(clause: str, claims: list[ExtractedClaim]) -> None:
    # 1. Negative / untouched file claims
    for pat in (_NEG_VERB_RE, _LEFT_UNCHANGED_RE, _SUBJECT_UNCHANGED_RE, _NO_CHANGES_TO_RE):
        m = pat.search(clause)
        if m:
            candidates = _extract_path_candidates(m.group("rest"), allow_reserved_bare=True)
            if candidates:
                _emit_path_claims(
                    claims,
                    clause=clause,
                    candidates=candidates,
                    kind="file_unchanged",
                    allow_glob=True,
                )
                return

    # 2. Clean security / scan claims (check before generic "no ..." phrases)
    if _NO_FINDINGS_WARNING_RE.search(clause):
        _make_claim(
            claims,
            statement=clause,
            kind="no_findings",
            params={"severity": "warning"},
            confidence="medium",
            verifiable=True,
        )
        return
    if _NO_FINDINGS_INFO_RE.search(clause):
        _make_claim(
            claims,
            statement=clause,
            kind="no_findings",
            params={"severity": "info"},
            confidence="medium",
            verifiable=True,
        )
        return
    if _NO_FINDINGS_ERROR_RE.search(clause):
        _make_claim(
            claims,
            statement=clause,
            kind="no_findings",
            params={"severity": "error"},
            confidence="medium",
            verifiable=True,
        )
        return

    # 3. Signature changed & API compatibility
    sig_m = _SYM_SIG_RE.search(clause)
    if sig_m:
        sym = _strip_wrapping_markup(sig_m.group("sym"))
        if sym.endswith("()"):
            sym = sym[:-2]
        raw_path = sig_m.group("path")
        valid, err = _validate_extracted_path(raw_path, allow_glob=False)
        if valid is None:
            _append_invalid_path(
                claims,
                statement=clause,
                intended_kind="signature_changed",
                raw_path=raw_path,
                reason=err or "invalid path",
            )
        elif _SYMBOL_RE.match(sym):
            _make_claim(
                claims,
                statement=clause,
                kind="signature_changed",
                params={"path": valid, "symbol": sym},
                confidence="high",
                verifiable=True,
            )
        return

    api_m = _API_COMPAT_RE.search(clause)
    if api_m:
        raw_path = api_m.group("path")
        valid, err = _validate_extracted_path(raw_path, allow_glob=False)
        if valid is None:
            _append_invalid_path(
                claims,
                statement=clause,
                intended_kind="api_compatible",
                raw_path=raw_path,
                reason=err or "invalid path",
            )
        else:
            _make_claim(
                claims,
                statement=clause,
                kind="api_compatible",
                params={"path": valid},
                confidence="medium",
                verifiable=True,
            )
        return

    # 4. Dependency / config changes
    dep_m = _DEP_CHANGE_RE.search(clause)
    if dep_m:
        pkg = _strip_wrapping_markup(dep_m.group("pkg"))
        raw_path = dep_m.group("path")
        valid, err = _validate_extracted_path(raw_path, allow_glob=False)
        if valid is None:
            _append_invalid_path(
                claims,
                statement=clause,
                intended_kind="dependency_changed",
                raw_path=raw_path,
                reason=err or "invalid path",
            )
        elif pkg and len(pkg) <= 128:
            _make_claim(
                claims,
                statement=clause,
                kind="dependency_changed",
                params={"path": valid, "package": pkg},
                confidence="high",
                verifiable=True,
            )
        return

    cfg_m = _CFG_CHANGE_RE.search(clause)
    if cfg_m:
        key = _strip_wrapping_markup(cfg_m.group("key"))
        raw_path = cfg_m.group("path")
        valid, err = _validate_extracted_path(raw_path, allow_glob=False)
        if valid is None:
            _append_invalid_path(
                claims,
                statement=clause,
                intended_kind="config_changed",
                raw_path=raw_path,
                reason=err or "invalid path",
            )
        elif key and len(key) <= 200:
            _make_claim(
                claims,
                statement=clause,
                kind="config_changed",
                params={"path": valid, "key": key},
                confidence="high",
                verifiable=True,
            )
        return

    # 5. Symbol renamed / defined / removed (must run before generic file_exists / file_removed)
    sym_ren_m = _SYM_RENAME_RE.search(clause)
    if sym_ren_m:
        old_sym = _strip_wrapping_markup(sym_ren_m.group("old")).removesuffix("()")
        new_sym = _strip_wrapping_markup(sym_ren_m.group("new")).removesuffix("()")
        raw_path = sym_ren_m.group("path")
        if (
            _looks_like_symbol(old_sym, was_explicit=True)
            and _looks_like_symbol(new_sym, was_explicit=True)
            and _looks_like_path_token(raw_path, allow_reserved_bare=True)
            and not _looks_like_path_token(old_sym)
            and not _looks_like_path_token(new_sym)
        ):
            valid_path, err = _validate_extracted_path(raw_path, allow_glob=False)
            if valid_path is None:
                _append_invalid_path(
                    claims,
                    statement=clause,
                    intended_kind="symbol_defined",
                    raw_path=raw_path,
                    reason=err or "invalid path",
                )
            else:
                _make_claim(
                    claims,
                    statement=clause,
                    kind="symbol_removed",
                    params={"path": valid_path, "symbol": old_sym},
                    confidence="high",
                    verifiable=True,
                )
                _make_claim(
                    claims,
                    statement=clause,
                    kind="symbol_defined",
                    params={"path": valid_path, "symbol": new_sym},
                    confidence="high",
                    verifiable=True,
                )
            _extract_subjective_from_clause(clause, claims)
            return

    for sym_pat, sym_kind in ((_SYM_ADD_RE, "symbol_defined"), (_SYM_REMOVE_RE, "symbol_removed")):
        sm = sym_pat.search(clause)
        if sm:
            raw_syms = sm.group("syms")
            raw_path = sm.group("path")
            explicit_kw = bool(
                re.search(
                    r"\b(?:function|func|def|method|class|interface|struct|enum|type|trait|constant|variable|symbol|helper)s?\b",
                    clause[: sm.start("syms")],
                    re.IGNORECASE,
                )
            )
            backticked = "`" in raw_syms or "()" in raw_syms
            syms = _split_symbol_list(raw_syms)
            valid_syms = [s for s in syms if _looks_like_symbol(s, was_explicit=(explicit_kw or backticked))]
            if valid_syms and _looks_like_path_token(raw_path, allow_reserved_bare=True):
                valid_path, err = _validate_extracted_path(raw_path, allow_glob=False)
                if valid_path is None:
                    _append_invalid_path(
                        claims,
                        statement=clause,
                        intended_kind=sym_kind,
                        raw_path=raw_path,
                        reason=err or "invalid path",
                    )
                else:
                    for sym in valid_syms:
                        _make_claim(
                            claims,
                            statement=clause,
                            kind=sym_kind,
                            params={"path": valid_path, "symbol": sym},
                            confidence="high",
                            verifiable=True,
                        )
                _extract_subjective_from_clause(clause, claims)
                return

    # 6. Test claims (explicit commands first, then generic "tests pass")
    py_test_m = _RAN_PYTHON_TEST_RE.search(clause)
    if py_test_m:
        exe = py_test_m.group("exe")
        mod = py_test_m.group("mod").lower()
        kind, params, conf, verif = _parse_test_command(
            [exe, "-m", mod], py_test_m.group("args"), clause
        )
        _make_claim(claims, statement=clause, kind=kind, params=params, confidence=conf, verifiable=verif)
        return

    tool_test_m = _RAN_TOOL_TEST_RE.search(clause)
    if tool_test_m:
        tool = tool_test_m.group("tool").lower()
        base_cmd = ["python", "-m", "unittest"] if tool == "unittest" else [tool]
        kind, params, conf, verif = _parse_test_command(
            base_cmd, tool_test_m.group("args"), clause
        )
        _make_claim(claims, statement=clause, kind=kind, params=params, confidence=conf, verifiable=verif)
        return

    alt_test_m = _RAN_ALT_RUNNER_RE.search(clause)
    if alt_test_m:
        base_cmd = alt_test_m.group("cmd").lower().split()
        kind, params, conf, verif = _parse_test_command(
            base_cmd, alt_test_m.group("args"), clause
        )
        _make_claim(claims, statement=clause, kind=kind, params=params, confidence=conf, verifiable=verif)
        return

    if _GENERIC_TEST_PASS_RE.search(clause):
        _make_claim(
            claims,
            statement=clause,
            kind="test_passes",
            params={"command_specified": False, "reason": "no executable test command or report path specified"},
            confidence="low",
            verifiable=False,
        )
        return

    # 7. Renamed / moved files
    ren_m = _RENAME_FILE_RE.search(clause)
    if ren_m:
        old_raw, new_raw = ren_m.group("old"), ren_m.group("new")
        if _looks_like_path_token(old_raw) and _looks_like_path_token(new_raw):
            old_ok, old_err = _validate_extracted_path(old_raw, allow_glob=True)
            new_ok, new_err = _validate_extracted_path(new_raw, allow_glob=False)
            if old_ok is None:
                _append_invalid_path(claims, statement=clause, intended_kind="file_removed", raw_path=old_raw, reason=old_err or "invalid path")
            else:
                _make_claim(claims, statement=clause, kind="file_removed", params={"path": old_ok}, confidence="high", verifiable=True)
            if new_ok is None:
                _append_invalid_path(claims, statement=clause, intended_kind="file_exists", raw_path=new_raw, reason=new_err or "invalid path")
            else:
                _make_claim(claims, statement=clause, kind="file_exists", params={"path": new_ok}, confidence="high", verifiable=True)
            return

    # 8. File removed (distinguish "removed unused imports from src/a.py" -> file_changed)
    rem_m = _FILE_REMOVE_RE.search(clause) or _PASSIVE_FILE_REMOVE_RE.search(clause)
    if rem_m:
        rest = rem_m.group("rest") if "rest" in rem_m.groupdict() else rem_m.group("path")
        candidates = _extract_path_candidates(rest, allow_reserved_bare=True)
        if candidates:
            in_file_mod = bool(
                re.search(r"\S+\s+(?:from|in|inside|within)\s+\S+", rest, re.IGNORECASE)
                and not _looks_like_path_token(rest.split()[0], allow_reserved_bare=True)
            )
            if in_file_mod:
                _emit_path_claims(
                    claims,
                    clause=clause,
                    candidates=candidates,
                    kind="file_changed",
                    allow_glob=True,
                    map_doc_to_docs_updated=True,
                )
            else:
                _emit_path_claims(
                    claims,
                    clause=clause,
                    candidates=candidates,
                    kind="file_removed",
                    allow_glob=True,
                )
            _extract_subjective_from_clause(clause, claims)
            return

    # 9. File created / added (distinguish "added tests in tests/test_a.py" -> file_changed)
    cre_m = _FILE_CREATE_RE.search(clause) or _PASSIVE_FILE_CREATE_RE.search(clause)
    if cre_m:
        rest = cre_m.group("rest") if "rest" in cre_m.groupdict() else cre_m.group("path")
        candidates = _extract_path_candidates(rest, allow_reserved_bare=True)
        if candidates:
            in_file_mod = bool(
                re.search(r"\S+\s+(?:in|to|into|inside|within)\s+\S+", rest, re.IGNORECASE)
                and not _looks_like_path_token(rest.split()[0], allow_reserved_bare=True)
            )
            if in_file_mod:
                _emit_path_claims(
                    claims,
                    clause=clause,
                    candidates=candidates,
                    kind="file_changed",
                    allow_glob=True,
                    map_doc_to_docs_updated=True,
                )
            else:
                _emit_path_claims(
                    claims,
                    clause=clause,
                    candidates=candidates,
                    kind="file_exists",
                    allow_glob=False,
                )
            _extract_subjective_from_clause(clause, claims)
            return

    # 10. File modified / updated / docs updated
    chg_m = _FILE_CHANGE_RE.search(clause) or _PASSIVE_FILE_CHANGE_RE.search(clause)
    if chg_m:
        rest = chg_m.group("rest") if "rest" in chg_m.groupdict() else chg_m.group("path")
        candidates = _extract_path_candidates(rest, allow_reserved_bare=True)
        if candidates:
            _emit_path_claims(
                claims,
                clause=clause,
                candidates=candidates,
                kind="file_changed",
                allow_glob=True,
                map_doc_to_docs_updated=True,
            )
            _extract_subjective_from_clause(clause, claims)
            return

    # 11. Generic docs updated ("updated documentation", "updated docs")
    if _DOCS_GENERIC_RE.search(clause):
        doc_candidates = _extract_path_candidates(clause)
        if doc_candidates:
            _emit_path_claims(
                claims,
                clause=clause,
                candidates=doc_candidates,
                kind="docs_updated",
                allow_glob=True,
                confidence="medium",
            )
        else:
            _make_claim(claims, statement=clause, kind="docs_updated", params={}, confidence="medium", verifiable=True)
        return

    # 12. Subjective / unmeasurable claims
    _extract_subjective_from_clause(clause, claims)


def extract_claims_from_text(text: str) -> list[ExtractedClaim]:
    """Deterministically extract structured and subjective claims from text.

    Operates strictly offline with zero external models and enforces a
    ``256 KiB`` input size bound (:const:`MAX_NL_INPUT_BYTES`).
    """

    if not isinstance(text, str):
        raise NLClaimError("natural-language claims input must be a string")
    byte_len = len(text.encode("utf-8", errors="replace"))
    if byte_len > MAX_NL_INPUT_BYTES:
        raise NLClaimError(
            f"natural-language input exceeds {MAX_NL_INPUT_BYTES} byte limit ({byte_len} bytes)"
        )

    raw_claims: list[ExtractedClaim] = []
    for clause in _segment_text(text):
        _extract_from_clause(clause, raw_claims)

    # Deduplicate identical claims deterministically while preserving order and sequential IDs.
    deduped: list[ExtractedClaim] = []
    seen_keys: set[tuple[str, str]] = set()
    for item in raw_claims:
        if item.verifiable:
            key = (item.kind, json.dumps(item.params, sort_keys=True, ensure_ascii=False))
        else:
            key = (item.kind, item.statement.lower() + "|" + json.dumps(item.params, sort_keys=True, ensure_ascii=False))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(
            ExtractedClaim(
                id=f"C{len(deduped) + 1}",
                statement=item.statement,
                kind=item.kind,
                params=item.params,
                confidence=item.confidence,
                verifiable=item.verifiable,
            )
        )
    return deduped


def _summarize_task_description(text: str) -> str:
    cleaned = clean_inline(text)
    if not cleaned:
        return "No task claims provided."
    if len(cleaned) <= 240:
        return cleaned
    return cleaned[:237].rstrip() + "..."


def build_contract_dict_from_text(
    text: str,
    *,
    task_id: str = "nl-claims",
    title: str = "Natural language claims",
) -> tuple[dict[str, object], list[ExtractedClaim]]:
    """Build a :func:`ctxproof.agent.parse_contract`-compatible dict and extracted claim list."""

    extracted = extract_claims_from_text(text)
    clean_id = task_id.strip()
    if not _TASK_ID_RE.match(clean_id):
        raise NLClaimError(f"task_id must match {_TASK_ID_RE.pattern}")
    clean_title = clean_inline(title)[:200] or "Natural language claims"
    description = _summarize_task_description(text)

    contract_claims: list[dict[str, object]] = []
    for item in extracted:
        if not item.verifiable:
            continue
        entry: dict[str, object] = {
            "id": item.id,
            "statement": item.statement[:500],
            "kind": item.kind,
            "required": True,
        }
        entry.update(_copy_json_dict(item.params))
        contract_claims.append(entry)

    contract_dict: dict[str, object] = {
        "schema": NL_CLAIM_SCHEMA_VERSION,
        "task": {
            "id": clean_id,
            "title": clean_title,
            "description": description,
        },
        "claims": contract_claims,
    }
    return contract_dict, extracted


def _toml_value(val: object) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, (list, tuple)):
        return "[" + ", ".join(json.dumps(str(x), ensure_ascii=False) for x in val) + "]"
    return json.dumps(str(val), ensure_ascii=False)


def _contract_dict_to_toml(
    contract_dict: dict[str, object],
    extracted: list[ExtractedClaim],
) -> str:
    task = contract_dict["task"]
    assert isinstance(task, dict)
    lines = [
        "# Generated deterministically by ctxproof nl_claims",
        f"schema = {int(contract_dict.get('schema', 1))}",
        "",
        "[task]",
        f"id = {_toml_value(task.get('id', 'nl-claims'))}",
        f"title = {_toml_value(task.get('title', 'Natural language claims'))}",
        f"description = {_toml_value(task.get('description', ''))}",
        "",
    ]
    raw_claims = contract_dict.get("claims")
    if isinstance(raw_claims, list) and raw_claims:
        for claim in raw_claims:
            if not isinstance(claim, dict):
                continue
            lines.append("[[claims]]")
            for key in ("id", "statement", "kind", "required"):
                if key in claim:
                    lines.append(f"{key} = {_toml_value(claim[key])}")
            for key, val in claim.items():
                if key not in {"id", "statement", "kind", "required"}:
                    lines.append(f"{key} = {_toml_value(val)}")
            lines.append("")
    else:
        lines.append("# No verifiable structured claims were extracted from input text.")
        lines.append("")

    unverifiable = [c for c in extracted if not c.verifiable]
    if unverifiable:
        lines.append("# Unverifiable / excluded claims (kept transparent for audit):")
        for item in unverifiable:
            lines.append(
                f"# - {item.id} [{item.kind}]: {clean_inline(item.statement)}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _unverifiable_claim_record(claim: ExtractedClaim) -> dict[str, object]:
    if claim.kind == "subjective":
        reason = "Subjective or unmeasurable claim cannot be verified deterministically."
        remediation = "Replace with concrete file, symbol, scan, or test assertions."
    elif claim.kind == "invalid_path":
        err = str(claim.params.get("reason") or "unsafe or repository-escaping path")
        reason = f"Rejected unsafe or invalid path: {err}."
        remediation = "Supply a safe repository-relative file path inside the repository."
    elif claim.kind == "test_passes":
        reason = (
            "Test claim specifies no executable command or test report proof; "
            "cannot verify passively."
        )
        remediation = (
            "Specify a test command (for example 'ran pytest tests/test_foo.py') "
            "and run with run_checks=True."
        )
    else:
        reason = str(claim.params.get("reason") or "Claim is not deterministically verifiable.")
        remediation = "Supply concrete repository evidence."

    return {
        "id": claim.id,
        "statement": claim.statement,
        "kind": claim.kind,
        "params": _copy_json_dict(claim.params),
        "confidence": claim.confidence,
        "verifiable": False,
        "status": "UNVERIFIABLE",
        "state": "UNVERIFIABLE",
        "verdict": "unverified",
        "reason": reason,
        "evidence_source": "nl-extractor",
        "confidence_limitations": reason,
        "remediation": remediation,
        "evidence": {"kind": "none"},
    }


def _map_verified_claim(
    extracted: ExtractedClaim,
    result: ClaimResult,
    *,
    run_checks: bool,
    exec_block_reason: str | None,
) -> dict[str, object]:
    if (
        result.kind == "test_passes"
        and result.status == "unverified"
        and not run_checks
        and result.evidence.get("report_source") == "none"
    ):
        status = "UNVERIFIABLE"
        verdict = "unverified"
        reason = (
            "Test claim cannot be verified when run_checks=False and no structured test report exists."
        )
        remediation = "Re-run with run_checks=True (permitted by policy) or supply structured test evidence."
        evidence_source = "none"
    elif result.kind == "test_passes" and result.status == "unverified" and exec_block_reason:
        status = "INCONCLUSIVE"
        verdict = "unverified"
        reason = exec_block_reason
        remediation = f"Permit execution in policy/ExecutionPolicy: {exec_block_reason}"
        evidence_source = result.evidence_source
    elif result.status == "verified":
        status = "VERIFIED"
        verdict = "verified"
        reason = result.reason
        remediation = result.remediation
        evidence_source = result.evidence_source
    elif result.status == "refuted":
        status = "FAILED"
        verdict = "refuted"
        reason = result.reason
        remediation = result.remediation
        evidence_source = result.evidence_source
    else:
        status = result.state if result.state in {"UNVERIFIABLE", "INCONCLUSIVE"} else "INCONCLUSIVE"
        verdict = "unverified"
        reason = result.reason
        remediation = result.remediation
        evidence_source = result.evidence_source

    return {
        "id": extracted.id,
        "statement": extracted.statement,
        "kind": extracted.kind,
        "params": _copy_json_dict(extracted.params),
        "confidence": extracted.confidence,
        "verifiable": True,
        "status": status,
        "state": status,
        "verdict": verdict,
        "reason": reason,
        "evidence_source": evidence_source,
        "confidence_limitations": result.confidence_limitations,
        "remediation": remediation,
        "evidence": _copy_json_dict(dict(result.evidence)),
    }


def _check_literal_containment(
    root: Path,
    extracted: list[ExtractedClaim],
) -> tuple[list[ExtractedClaim], dict[str, ExtractedClaim]]:
    """Demote literal-path claims whose target escapes ``root`` via symlink/junction."""

    safe_verifiable: list[ExtractedClaim] = []
    demoted: dict[str, ExtractedClaim] = {}
    for item in extracted:
        if not item.verifiable:
            continue
        raw_path = item.params.get("path")
        if (
            isinstance(raw_path, str)
            and not any(ch in raw_path for ch in "*?[")
            and repo_path(root, raw_path) is None
        ):
            demoted[item.id] = ExtractedClaim(
                id=item.id,
                statement=item.statement,
                kind="invalid_path",
                params={
                    "intended_kind": item.kind,
                    "path": raw_path,
                    "reason": f"path '{raw_path}' escapes repository root",
                },
                confidence="low",
                verifiable=False,
            )
            continue
        safe_verifiable.append(item)
    return safe_verifiable, demoted


def verify_natural_language_claims(
    root: Path,
    text: str,
    *,
    config: Config | None = None,
    base: str | None = None,
    staged: bool = False,
    run_checks: bool = False,
    execution_policy: ExecutionPolicy | None = None,
    policy: TrustedPolicy | None = None,
) -> NLVerificationResult:
    """Extract and deterministically verify natural-language claims against ``root``."""

    contract_dict, extracted = build_contract_dict_from_text(text)
    task_summary = str(contract_dict["task"]["description"])  # type: ignore[index]
    generated_toml = _contract_dict_to_toml(contract_dict, extracted)

    safe_verifiable, demoted_links = _check_literal_containment(root, extracted)
    effective_extracted: list[ExtractedClaim] = [
        demoted_links[item.id] if item.id in demoted_links else item for item in extracted
    ]
    if demoted_links:
        contract_dict = {
            **contract_dict,
            "claims": [
                claim
                for claim in contract_dict["claims"]  # type: ignore[attr-defined]
                if isinstance(claim, dict) and claim.get("id") not in demoted_links
            ],
        }
        generated_toml = _contract_dict_to_toml(contract_dict, effective_extracted)

    exec_allowed = bool(run_checks)
    exec_block_reason: str | None = None
    if run_checks and execution_policy is not None and not execution_policy.allow_execution:
        exec_allowed = False
        exec_block_reason = "execution blocked by execution policy (allow_execution = False)"
    if run_checks and policy is not None and policy.active and not policy.allow_execution:
        exec_allowed = False
        exec_block_reason = "execution blocked by trusted policy (allow_execution = false)"

    require_sandbox = bool(execution_policy.require_sandbox) if execution_policy is not None else False
    prefix_blocked: dict[str, str] = {}
    if exec_allowed and execution_policy is not None:
        for item in safe_verifiable:
            if item.kind != "test_passes":
                continue
            cmd = item.params.get("command")
            if isinstance(cmd, list):
                try:
                    validate_command([str(p) for p in cmd], root, execution_policy)
                except ExecutionSecurityError as exc:
                    prefix_blocked[item.id] = clean_inline(exc)

    by_id: dict[str, ClaimResult] = {}
    if contract_dict["claims"]:  # type: ignore[index]
        # Avoid executing commands blocked by execution_policy prefix rules.
        if prefix_blocked:
            runnable_claims = [
                c
                for c in contract_dict["claims"]  # type: ignore[attr-defined]
                if isinstance(c, dict) and c.get("id") not in prefix_blocked
            ]
            blocked_claims = [
                c
                for c in contract_dict["claims"]  # type: ignore[attr-defined]
                if isinstance(c, dict) and c.get("id") in prefix_blocked
            ]
            report = scan(
                root,
                config or Config(),
                staged=staged,
                base=base,
                policy=policy,
            )
            if runnable_claims:
                contract = parse_contract({**contract_dict, "claims": runnable_claims}, source="nl-claims")
                ver_res = verify_contract(
                    root,
                    contract,
                    report,
                    run_checks=exec_allowed,
                    policy=policy,
                    require_sandbox=require_sandbox,
                )
                for cr in ver_res.claims:
                    by_id[cr.id] = cr
            if blocked_claims:
                contract_blk = parse_contract({**contract_dict, "claims": blocked_claims}, source="nl-claims")
                ver_blk = verify_contract(
                    root,
                    contract_blk,
                    report,
                    run_checks=False,
                    policy=policy,
                    require_sandbox=require_sandbox,
                )
                for cr in ver_blk.claims:
                    by_id[cr.id] = cr
        else:
            contract = parse_contract(contract_dict, source="nl-claims")
            report = scan(
                root,
                config or Config(),
                staged=staged,
                base=base,
                policy=policy,
            )
            ver_res: VerificationResult = verify_contract(
                root,
                contract,
                report,
                run_checks=exec_allowed,
                policy=policy,
                require_sandbox=require_sandbox,
            )
            for cr in ver_res.claims:
                by_id[cr.id] = cr

    claims_out: list[dict[str, object]] = []
    for item in effective_extracted:
        if not item.verifiable or item.id not in by_id:
            claims_out.append(_unverifiable_claim_record(item))
        else:
            reason_override = prefix_blocked.get(item.id) or exec_block_reason
            claims_out.append(
                _map_verified_claim(
                    item,
                    by_id[item.id],
                    run_checks=run_checks,
                    exec_block_reason=reason_override,
                )
            )

    extracted_count = len(effective_extracted)
    verifiable_count = sum(1 for item in effective_extracted if item.verifiable)
    unverifiable_count = extracted_count - verifiable_count

    failed_n = sum(1 for c in claims_out if c["status"] == "FAILED")
    verified_n = sum(1 for c in claims_out if c["status"] == "VERIFIED")
    inconclusive_n = sum(1 for c in claims_out if c["status"] == "INCONCLUSIVE")
    unverifiable_n = sum(1 for c in claims_out if c["status"] == "UNVERIFIABLE")

    if failed_n > 0:
        status = "FAILED"
        verdict = "failed"
    elif extracted_count == 0:
        status = "UNVERIFIABLE"
        verdict = "unverified"
    elif verified_n > 0 and inconclusive_n == 0 and unverifiable_n == 0:
        status = "VERIFIED"
        verdict = "verified"
    elif verified_n > 0:
        status = "PARTIALLY_VERIFIED"
        verdict = "unverified"
    elif inconclusive_n > 0:
        status = "INCONCLUSIVE"
        verdict = "unverified"
    else:
        status = "UNVERIFIABLE"
        verdict = "unverified"

    return NLVerificationResult(
        task_summary=task_summary,
        extracted_count=extracted_count,
        verifiable_count=verifiable_count,
        unverifiable_count=unverifiable_count,
        verdict=verdict,
        status=status,
        claims=tuple(claims_out),
        generated_contract_toml=generated_toml,
    )


def render_nl_result(res: NLVerificationResult, fmt: str = "text") -> str:
    """Render :class:`NLVerificationResult` as ``text``, ``markdown``, ``json``, or ``toml``."""

    if fmt == "toml":
        text = res.generated_contract_toml
        return text if text.endswith("\n") else text + "\n"

    if fmt == "json":
        payload = {
            "tool": "ctxproof",
            "version": __version__,
            "schema": AGENT_SCHEMA_VERSION,
            "result": res.to_dict(),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    if fmt == "markdown":
        lines = [
            "# ctxproof natural language claim verification",
            "",
            f"**Status:** `{res.status}` \u00b7 **Verdict:** `{res.verdict}` "
            f"\u00b7 **Extracted:** {res.extracted_count} "
            f"({res.verifiable_count} verifiable, {res.unverifiable_count} unverifiable)",
            "",
            f"**Summary:** {_md_text(res.task_summary)}",
            "",
            "| ID | Kind | Verifiable | Status | Statement | Reason |",
            "|---|---|---|---|---|---|",
        ]
        for claim in res.claims:
            verif_label = "yes" if claim.get("verifiable") else "no"
            lines.append(
                f"| {_md_table_code(claim.get('id'))} "
                f"| {_md_text(claim.get('kind'))} "
                f"| {verif_label} "
                f"| {_md_table_code(claim.get('status'))} "
                f"| {_md_text(claim.get('statement'))} "
                f"| {_md_text(claim.get('reason'))} |"
            )
        if not res.claims:
            lines.append("| `-` | `-` | no | `UNVERIFIABLE` | No claims extracted | Input contained no recognizable claims |")
        lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    if fmt == "text":
        lines = [
            f"ctxproof v{__version__} \u00b7 natural language claim verification",
            "",
            f"  Summary      {clean_inline(res.task_summary)}",
            f"  Status       {res.status}",
            f"  Verdict      {res.verdict.upper()}",
            f"  Extracted    {res.extracted_count} ({res.verifiable_count} verifiable, {res.unverifiable_count} unverifiable)",
            "",
        ]
        for claim in res.claims:
            status_val = str(claim.get("status", "UNVERIFIABLE"))
            badge = _STATUS_BADGE.get(status_val, "UNKN")
            verif = "verifiable" if claim.get("verifiable") else "unverifiable"
            lines.append(f"  {badge}  {claim.get('id')}  {claim.get('kind')}  ({verif}, {status_val})")
            lines.append(f"        claim:  {clean_inline(claim.get('statement'))}")
            lines.append(f"        reason: {clean_inline(claim.get('reason'))}")
            lines.append("")
        if not res.claims:
            lines.append("  No recognizable claims were extracted from the provided text.")
            lines.append("")
        lines.append("  Verdict is derived from deterministic repository evidence, not from prose.")
        return "\n".join(lines) + "\n"

    raise ValueError(f"unknown format: {fmt!r}")
