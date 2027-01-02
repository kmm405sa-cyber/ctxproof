"""Centralized execution security layer and optional sandbox backend registry."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from .paths import posix, repo_path
from .textsafe import clean_inline

DEFAULT_TIMEOUT_SECONDS = 120
MAX_TIMEOUT_SECONDS = 300
DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024

DEFAULT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "OS",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "PYTHONUTF8",
        "PYTHONDONTWRITEBYTECODE",
        "VIRTUAL_ENV",
    }
)

_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:token|secret|password|passwd|api[_-]?key|apikey|credential|"
    r"private|auth|cookie|session|dsn|signature|signing|ssh_auth)"
)

_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\bsk-(?:proj-|svcacct-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"https://(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|"
        r"(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)"
    ),
    re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s:@]+):([^/\s@]+)@"),
    re.compile(
        r"(?i)(?:password|passwd|secret|token|api[_-]?key|authorization|bearer)\s*[:=]\s*[\"']?[^\s\"';,]{6,}[\"']?"
    ),
)

_BEGIN_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))"
)


class ExecutionSecurityError(Exception):
    """Raised when command execution violates security policy or sandbox requirements."""


@dataclass(frozen=True)
class SandboxCapability:
    """Actual isolation capabilities exposed by an execution backend."""

    name: str
    available: bool
    isolated: bool
    isolation_level: str  # "isolated" | "restricted-direct"
    filesystem_mode: str
    network_restricted: bool
    notes: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "available": self.available,
            "isolated": self.isolated,
            "isolation_level": self.isolation_level,
            "filesystem_mode": self.filesystem_mode,
            "network_restricted": self.network_restricted,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ExecutionPolicy:
    """Policy governing any subprocess spawned by ctxproof."""

    allow_execution: bool = False
    require_sandbox: bool = False
    preferred_sandbox: str = "auto"  # "auto" | "bwrap" | "firejail" | "none"
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    allowed_command_prefixes: tuple[tuple[str, ...], ...] = ()
    env_allowlist: frozenset[str] = DEFAULT_ENV_ALLOWLIST
    allow_network_in_sandbox: bool = False
    writable_work_dir: Path | None = None


@dataclass(frozen=True)
class ExecutionResult:
    """Bounded, provenance-tracked outcome of a subprocess invocation."""

    executed: bool
    command: tuple[str, ...]
    exit_code: int | None
    timed_out: bool
    duration_ms: float
    stdout: str
    stderr: str
    output_sha256: str
    stdout_bytes: int
    stderr_bytes: int
    truncated: bool
    backend: str
    isolated: bool
    isolation_level: str
    network_restricted: bool
    env_allowlisted: bool = True

    def provenance(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "isolated": self.isolated,
            "isolation_level": self.isolation_level,
            "network_restricted": self.network_restricted,
            "env_allowlisted": self.env_allowlisted,
        }


def build_sanitized_env(
    *,
    allowlist: frozenset[str] = DEFAULT_ENV_ALLOWLIST,
    base_env: Mapping[str, str] | None = None,
    temp_dir: Path | None = None,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a minimal, secret-stripped child environment."""

    source = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for key in allowlist:
        if _SECRET_ENV_KEY_RE.search(key):
            continue
        value = source.get(key)
        if value is not None:
            env[key] = value
    if temp_dir is not None:
        tmp = str(temp_dir)
        env["TMPDIR"] = tmp
        env["TEMP"] = tmp
        env["TMP"] = tmp
        env["HOME"] = tmp
        if os.name == "nt":
            env["USERPROFILE"] = tmp
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env.setdefault("PYTHONUTF8", "1")
    if extra:
        for k, v in extra.items():
            if not _SECRET_ENV_KEY_RE.search(k):
                env[k] = v
    return env


def secret_values_from_env(base_env: Mapping[str, str] | None = None) -> list[str]:
    """Collect non-trivial values of secret-named environment variables for redaction."""

    source = os.environ if base_env is None else base_env
    values: list[str] = []
    for key, value in source.items():
        if _SECRET_ENV_KEY_RE.search(key) and isinstance(value, str) and len(value) >= 8:
            values.append(value)
    values.sort(key=len, reverse=True)
    return values


def redact_secrets(
    text: str,
    *,
    extra_secrets: list[str] | tuple[str, ...] = (),
) -> str:
    """Scrub ANSI sequences, secret patterns, private keys, and env values."""

    redacted = _ANSI_ESCAPE_RE.sub("", text)
    redacted = _BEGIN_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", redacted)
    for pattern in _REDACTION_PATTERNS:
        if "([^/\\s:@]+):([^/\\s@]+)@" in pattern.pattern:
            redacted = pattern.sub(lambda m: m.group(0).replace(m.group(2), "[REDACTED]"), redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    for value in extra_secrets:
        if value and len(value) >= 8 and value in redacted:
            redacted = redacted.replace(value, "[REDACTED]")
    return redacted


def detect_sandbox_backends() -> dict[str, SandboxCapability]:
    """Probe available execution backends cleanly without running untrusted commands."""

    is_linux = sys.platform.startswith("linux")
    bwrap_path = shutil.which("bwrap") if is_linux else None
    firejail_path = shutil.which("firejail") if is_linux else None
    return {
        "bwrap": SandboxCapability(
            name="bwrap",
            available=bool(bwrap_path and is_linux),
            isolated=True,
            isolation_level="isolated",
            filesystem_mode="read-only repository bind + ephemeral /tmp",
            network_restricted=True,
            notes="Linux bubblewrap namespace isolation (mount, PID, user, network)."
            if bwrap_path and is_linux
            else "Unavailable on this platform or bwrap not found on PATH.",
        ),
        "firejail": SandboxCapability(
            name="firejail",
            available=bool(firejail_path and is_linux),
            isolated=True,
            isolation_level="isolated",
            filesystem_mode="read-only host mounts + private /tmp",
            network_restricted=True,
            notes="Linux firejail sandbox (--net=none, --private-tmp)."
            if firejail_path and is_linux
            else "Unavailable on this platform or firejail not found on PATH.",
        ),
        "restricted-direct": SandboxCapability(
            name="restricted-direct",
            available=True,
            isolated=False,
            isolation_level="restricted-direct",
            filesystem_mode="unisolated host filesystem (repo containment checked on relative exe)",
            network_restricted=False,
            notes=(
                "Direct subprocess with shell=False, env allowlist, secret stripping, "
                "timeout, process-tree termination, and output caps. NOT an OS sandbox."
            ),
        ),
    }


def select_backend(policy: ExecutionPolicy) -> SandboxCapability:
    """Resolve the active execution backend, failing closed when isolation cannot be met."""

    backends = detect_sandbox_backends()
    pref = policy.preferred_sandbox.strip().lower()
    if pref not in {"auto", "bwrap", "firejail", "none"}:
        raise ExecutionSecurityError(f"unknown sandbox backend preference: {policy.preferred_sandbox!r}")

    if pref in {"bwrap", "firejail"}:
        cap = backends[pref]
        if not cap.available:
            raise ExecutionSecurityError(
                f"requested sandbox backend '{pref}' is unavailable on {sys.platform}"
            )
        return cap

    if pref == "auto":
        for name in ("bwrap", "firejail"):
            if backends[name].available:
                return backends[name]

    if policy.require_sandbox:
        raise ExecutionSecurityError(
            "isolated sandbox is required by policy, but no isolated backend "
            "(bwrap/firejail) is available on this system; refusing unisolated execution"
        )
    return backends["restricted-direct"]


def validate_command(
    command: tuple[str, ...] | list[str],
    root: Path,
    policy: ExecutionPolicy,
) -> tuple[str, ...]:
    """Validate structured command array, relative executable containment, and prefix allowlist."""

    if not command or any(not isinstance(part, str) or not part or "\0" in part for part in command):
        raise ExecutionSecurityError("command must be a non-empty array of clean strings")
    executable = command[0].strip()
    if not executable:
        raise ExecutionSecurityError("executable cannot be blank")

    if os.path.sep in executable or (os.path.altsep and os.path.altsep in executable):
        if not os.path.isabs(executable) and repo_path(root, posix(executable)) is None:
            raise ExecutionSecurityError(
                f"relative executable path escapes the repository: {executable}"
            )

    if policy.allowed_command_prefixes:
        argv = tuple(command)
        if not any(
            len(argv) >= len(prefix) and argv[: len(prefix)] == prefix
            for prefix in policy.allowed_command_prefixes
        ):
            raise ExecutionSecurityError(
                f"command executable/prefix not permitted by policy: {executable}"
            )
    return tuple(command)


def _wrap_command(
    argv: tuple[str, ...],
    root: Path,
    backend: SandboxCapability,
    policy: ExecutionPolicy,
) -> list[str]:
    if backend.name == "bwrap":
        cmd = [
            "bwrap",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--chdir",
            str(root),
        ]
        if not policy.allow_network_in_sandbox:
            cmd.append("--unshare-net")
        if policy.writable_work_dir is not None:
            cmd.extend(["--bind", str(policy.writable_work_dir), str(policy.writable_work_dir)])
        cmd.extend(["--", *argv])
        return cmd
    if backend.name == "firejail":
        cmd = ["firejail", "--quiet", "--private-tmp", f"--read-only={root}"]
        if not policy.allow_network_in_sandbox:
            cmd.append("--net=none")
        cmd.extend(["--", *argv])
        return cmd
    return list(argv)


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def execute_command(
    command: tuple[str, ...] | list[str],
    root: Path,
    policy: ExecutionPolicy,
    *,
    env_secrets: list[str] | tuple[str, ...] | None = None,
) -> ExecutionResult:
    """Execute ``command`` under ``policy`` with bounded capture and clean provenance."""

    if not policy.allow_execution:
        raise ExecutionSecurityError("execution is disabled by execution policy")
    argv = validate_command(command, root, policy)
    backend = select_backend(policy)
    timeout = max(1, min(MAX_TIMEOUT_SECONDS, int(policy.timeout_seconds)))
    cap = max(1024, int(policy.max_output_bytes))
    secrets = list(env_secrets) if env_secrets is not None else secret_values_from_env()
    wrapped = _wrap_command(argv, root, backend, policy)

    with tempfile.TemporaryDirectory(prefix="ctxproof-exec-") as sandbox_tmp:
        tmp_path = Path(sandbox_tmp)
        env = build_sanitized_env(allowlist=policy.env_allowlist, temp_dir=tmp_path)
        started = time.perf_counter()
        timed_out = False
        exit_code: int | None = None

        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            popen_kwargs: dict[str, object] = {
                "cwd": str(root),
                "stdin": subprocess.DEVNULL,
                "stdout": out_f,
                "stderr": err_f,
                "shell": False,
                "env": env,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True

            proc = subprocess.Popen(wrapped, **popen_kwargs)  # type: ignore[arg-type]
            try:
                exit_code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_tree(proc)

            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            out_f.seek(0, os.SEEK_END)
            stdout_bytes = out_f.tell()
            out_f.seek(0)
            raw_out = out_f.read(cap + 1)

            err_f.seek(0, os.SEEK_END)
            stderr_bytes = err_f.tell()
            err_f.seek(0)
            raw_err = err_f.read(cap + 1)

        truncated = len(raw_out) > cap or len(raw_err) > cap
        raw_out = raw_out[:cap]
        raw_err = raw_err[:cap]
        digest = hashlib.sha256(raw_out + b"\0" + raw_err).hexdigest()

        stdout_text = redact_secrets(raw_out.decode("utf-8", errors="replace"), extra_secrets=secrets)
        stderr_text = redact_secrets(raw_err.decode("utf-8", errors="replace"), extra_secrets=secrets)

        return ExecutionResult(
            executed=True,
            command=argv,
            exit_code=exit_code,
            timed_out=timed_out,
            duration_ms=duration_ms,
            stdout=stdout_text,
            stderr=stderr_text,
            output_sha256=digest,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            truncated=truncated,
            backend=backend.name,
            isolated=backend.isolated,
            isolation_level=backend.isolation_level,
            network_restricted=backend.network_restricted,
            env_allowlisted=True,
        )


def sanitize_single_line(text: str) -> str:
    """Normalize captured text for safe single-line terminal or summary display."""

    return clean_inline(_ANSI_ESCAPE_RE.sub("", text))
