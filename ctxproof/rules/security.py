"""SP rules: credentials and secrets accidentally introduced by a change."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import PurePosixPath

from ..paths import is_doc_path, is_test_path, suffix
from . import make

_SPECIFIC_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "AWS access key ID",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    ),
    (
        "GitHub token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
        ),
    ),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    (
        "OpenAI-style API key",
        re.compile(r"\bsk-(?:proj-|svcacct-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI API token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    (
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
)

_WEBHOOK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Slack webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ),
    (
        "Discord webhook URL",
        re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
    ),
)
_URL_CREDENTIAL_RE = re.compile(
    r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:(?P<password>[^/\s@]+)@[^\s/]+"
)

_NON_TOKEN_SECRET_HINT = re.compile(
    r"(?i)(?:api[_-]?key|apikey|secret|password|passwd|credential|"
    r"private[_-]?key|access[_-]?key)"
)
_ENTROPY_EXTRA_HINT = re.compile(
    r"(?i)(?:signing[_-]?key|encryption[_-]?key|passphrase|master[_-]?key|hmac[_-]?key|salt)"
)
_IDENT_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+|[0-9]+")
_CREDENTIAL_CONTEXT_WORDS = frozenset(
    {
        "api",
        "auth",
        "access",
        "refresh",
        "bearer",
        "session",
        "csrf",
        "xsrf",
        "jwt",
        "oauth",
        "oidc",
        "bot",
        "pat",
        "github",
        "gitlab",
        "slack",
        "discord",
        "npm",
        "pypi",
        "secret",
        "key",
        "credential",
        "private",
        "service",
        "client",
        "user",
        "admin",
    }
)
_BENIGN_TOKEN_CONTEXT = frozenset(
    {
        "budget",
        "count",
        "counts",
        "limit",
        "limits",
        "length",
        "max",
        "min",
        "mode",
        "name",
        "format",
        "type",
        "range",
        "opt",
        "estimator",
        "estimate",
        "size",
        "color",
        "font",
        "spacing",
        "radius",
        "theme",
        "design",
        "style",
    }
)


def _is_secret_identifier(raw_name: str, *, include_entropy_hints: bool = False) -> bool:
    """Return True when ``raw_name`` looks like a credential identifier rather than tokenizer metadata."""

    if _NON_TOKEN_SECRET_HINT.search(raw_name):
        return True
    if include_entropy_hints and _ENTROPY_EXTRA_HINT.search(raw_name):
        return True
    words = [w.lower() for w in _IDENT_WORD_RE.findall(raw_name)]
    if "token" not in words:
        return False
    word_set = set(words)
    if word_set & _BENIGN_TOKEN_CONTEXT and not (word_set & _CREDENTIAL_CONTEXT_WORDS):
        return False
    return True
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"

_TYPED_ASSIGN_RE = re.compile(
    rf"(?i)\b(?P<name>{_IDENT})\b\s*:\s*[A-Za-z_][\w.\[\]| ]*\s*=\s*"
    r"[\"'](?P<value>[^\"'\n]{8,})[\"']"
)
_QUOTED_ASSIGN_RE = re.compile(
    rf"(?i)[\"']?(?P<name>{_IDENT})[\"']?\s*(?::|=>|=)\s*"
    r"[\"'](?P<value>[^\"'\n]{8,})[\"']"
)
_ENV_ASSIGN_RE = re.compile(
    rf"(?i)^\s*(?:export\s+)?(?P<name>{_IDENT})\s*=\s*(?P<value>[^\s\"']{{8,}})\s*$"
)

_PLACEHOLDER_WORDS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "changeme",
        "change_me",
        "change-me",
        "example",
        "placeholder",
        "redacted",
        "dummy",
        "sample",
        "test",
        "testing",
        "todo",
        "fixme",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "undefined",
        "your_key",
        "your-key",
        "yourkey",
        "insert_here",
    }
)
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "changeme",
    "change_me",
    "placeholder",
    "redacted",
    "example",
    "dummy",
    "sample",
    "fixme",
    "todo",
    "xxxx",
)
_SAMPLE_MARKERS = ("EXAMPLE", "FAKE", "DUMMY", "PLACEHOLDER", "REDACTED", "XXXX")

_EXCLUDED_ENV_TEMPLATES = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema"}
)
_PRIVATE_KEY_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_xmss"}
)
_KEYSTORE_SUFFIXES = frozenset({".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"})
_CREDENTIAL_STORES = frozenset({".netrc", ".pypirc", ".htpasswd", ".pgpass", "credentials.json"})

_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b(?P<name>[A-Za-z0-9_]*(?:secret|token|password|passwd|api_?key|credential|"
    r"private_?key|signing_?key|encryption_?key|passphrase|master_?key|hmac_?key|salt)"
    r"[A-Za-z0-9_]*)\b[\"']?\s*(?::|=>|=)\s*"
    r"[\"'](?P<value>[A-Za-z0-9+/=_-]{24,})[\"']"
)


def _looks_like_placeholder(value: str) -> bool:
    stripped = value.strip()
    lower = stripped.lower()
    if len(stripped) < 8:
        return True
    if lower in _PLACEHOLDER_WORDS:
        return True
    if len(set(lower)) <= 2:
        return True
    if stripped[0] in "<${[" or stripped.startswith("{{") or stripped.startswith("%("):
        return True
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if stripped.endswith("..."):
        return True
    if lower.startswith(("process.env", "os.environ", "os.getenv", "getenv(")):
        return True
    return False


def _secret_in_line(text: str) -> str | None:
    """Return a finding message when ``text`` looks like it contains a credential."""

    for label, pattern in _SPECIFIC_SECRETS:
        match = pattern.search(text)
        if match is None:
            continue
        upper = match.group(0).upper()
        if any(marker in upper for marker in _SAMPLE_MARKERS):
            continue
        return f"possible {label} added (value hidden)"

    for label, pattern in _WEBHOOK_PATTERNS:
        match = pattern.search(text)
        if match is None:
            continue
        upper = match.group(0).upper()
        if any(marker in upper for marker in _SAMPLE_MARKERS):
            continue
        return f"possible {label} added (value hidden)"

    url_match = _URL_CREDENTIAL_RE.search(text)
    if url_match is not None:
        password = url_match.group("password")
        if not _looks_like_placeholder(password) and not any(
            marker in password.upper() for marker in _SAMPLE_MARKERS
        ):
            return "possible URL with embedded credentials added (value hidden)"

    for pattern in (_TYPED_ASSIGN_RE, _QUOTED_ASSIGN_RE, _ENV_ASSIGN_RE):
        match = pattern.search(text)
        if match is None:
            continue
        raw_name = match.group("name")
        if not _is_secret_identifier(raw_name):
            continue
        name = raw_name.lower()
        value = match.group("value")
        if _looks_like_placeholder(value):
            continue
        if pattern is _ENV_ASSIGN_RE and any(ch in value for ch in "(){};,:"):
            continue
        return f"hardcoded value assigned to '{name}' (value hidden)"
    return None


def check_sp001(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        for line in change.added:
            if not line.text.strip():
                continue
            message = _secret_in_line(line.text)
            if message is not None:
                findings.append(make("SP001", message, file=change.path, line=line.number))
    return findings


def _sensitive_kind(path: str) -> str | None:
    lowered = path.lower()
    posix = PurePosixPath(lowered)
    name = posix.name
    if name == ".env" or (
        name.startswith(".env.") and name not in _EXCLUDED_ENV_TEMPLATES
    ):
        return "environment file"
    if name in _PRIVATE_KEY_NAMES:
        return "private key file"
    if suffix(name) in _KEYSTORE_SUFFIXES:
        return "key or keystore file"
    if name in _CREDENTIAL_STORES:
        return "credential store"
    if len(posix.parts) >= 2 and posix.parts[-2:] == (".aws", "credentials"):
        return "AWS credential file"
    return None


def check_sp002(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted:
            continue
        kind = _sensitive_kind(change.path)
        if kind is not None:
            findings.append(
                make(
                    "SP002",
                    f"change touches a sensitive {kind} (value not read)",
                    file=change.path,
                )
            )
    return findings


def _shannon_entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _entropy_hit(text: str) -> str | None:
    match = _ENTROPY_ASSIGN_RE.search(text)
    if match is None:
        return None
    raw_name = match.group("name")
    if not _is_secret_identifier(raw_name, include_entropy_hints=True):
        return None
    value = match.group("value")
    if _looks_like_placeholder(value):
        return None
    entropy = _shannon_entropy(value)
    if entropy < 4.2:
        return None
    if value.startswith(("/", "http")) or "//" in value:
        return None
    name = raw_name.lower()
    return f"high-entropy literal assigned to '{name}' (entropy {entropy:.1f}, value hidden)"


def check_sp003(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if is_doc_path(change.path) or is_test_path(change.path):
            continue
        for line in change.added:
            if not line.text.strip():
                continue
            if _secret_in_line(line.text) is not None:
                continue
            message = _entropy_hit(line.text)
            if message is not None:
                findings.append(make("SP003", message, file=change.path, line=line.number))
    return findings
