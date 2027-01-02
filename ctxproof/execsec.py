"""Centralized execution security layer and optional sandbox backend registry."""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

from .paths import posix, repo_path
from .textsafe import clean_inline

DEFAULT_TIMEOUT_SECONDS = 120
MAX_TIMEOUT_SECONDS = 300
DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024

_VALID_SANDBOX_PREFERENCES: frozenset[str] = frozenset(
    {
        "auto",
        "bwrap",
        "firejail",
        "podman",
        "sandbox-exec",
        "windows-job-object",
        "none",
    }
)
_ISOLATED_BACKENDS: tuple[str, ...] = ("bwrap", "firejail", "sandbox-exec", "podman")
_SEATBELT_READONLY_PROFILE = "(version 1)(deny default)(allow process*)(allow file-read*)"

_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001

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
    isolation_level: str  # "isolated" | "resource-bounded" | "restricted-direct"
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
    preferred_sandbox: str = "auto"  # "auto" | "bwrap" | "firejail" | "podman" | "sandbox-exec" | "windows-job-object" | "none"
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    allowed_command_prefixes: tuple[tuple[str, ...], ...] = ()
    env_allowlist: frozenset[str] = DEFAULT_ENV_ALLOWLIST
    allow_network_in_sandbox: bool = False
    writable_work_dir: Path | None = None
    allow_unsafe: bool = False
    max_memory_mb: int | None = None
    max_cpu_seconds: int | None = None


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
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_memory_mb: int | None = None
    max_cpu_seconds: int | None = None
    job_object_attached: bool = False
    rlimits_configured: bool = False

    def provenance(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "isolated": self.isolated,
            "isolation_level": self.isolation_level,
            "network_restricted": self.network_restricted,
            "env_allowlisted": self.env_allowlisted,
            "resource_bounds": {
                "timeout_seconds": self.timeout_seconds,
                "max_output_bytes": self.max_output_bytes,
                "max_memory_mb": self.max_memory_mb,
                "max_cpu_seconds": self.max_cpu_seconds,
                "windows_job_object": self.job_object_attached,
                "posix_rlimits": self.rlimits_configured,
            },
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
    is_darwin = sys.platform == "darwin"
    is_windows = os.name == "nt"
    bwrap_path = shutil.which("bwrap") if is_linux else None
    firejail_path = shutil.which("firejail") if is_linux else None
    podman_path = shutil.which("podman")
    sandbox_exec_path = shutil.which("sandbox-exec") if is_darwin else None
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
        "podman": SandboxCapability(
            name="podman",
            available=bool(podman_path),
            isolated=True,
            isolation_level="isolated",
            filesystem_mode="rootless container read-only rootfs and read-only repository mount",
            network_restricted=True,
            notes="Rootless podman container isolation (--rm, --network=none, --read-only)."
            if podman_path
            else "Unavailable: podman not found on PATH.",
        ),
        "sandbox-exec": SandboxCapability(
            name="sandbox-exec",
            available=bool(sandbox_exec_path and is_darwin),
            isolated=True,
            isolation_level="isolated",
            filesystem_mode="Seatbelt read-only profile (deny default, allow process*, allow file-read*)",
            network_restricted=True,
            notes="macOS sandbox-exec Seatbelt profile (read-only filesystem, network denied)."
            if sandbox_exec_path and is_darwin
            else "Unavailable on this platform or sandbox-exec not found on PATH.",
        ),
        "windows-job-object": SandboxCapability(
            name="windows-job-object",
            available=is_windows,
            isolated=False,
            isolation_level="resource-bounded",
            filesystem_mode="unisolated host filesystem (Win32 Job Object process-tree & memory bounds only)",
            network_restricted=False,
            notes=(
                "Windows Job Object process-tree termination (KILL_ON_JOB_CLOSE) and "
                "optional memory/CPU bounds. NOT a filesystem or network OS sandbox."
            )
            if is_windows
            else "Unavailable on non-Windows platforms.",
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
    if pref not in _VALID_SANDBOX_PREFERENCES:
        raise ExecutionSecurityError(f"unknown sandbox backend preference: {policy.preferred_sandbox!r}")

    if pref in _ISOLATED_BACKENDS:
        cap = backends[pref]
        if not cap.available:
            raise ExecutionSecurityError(
                f"requested sandbox backend '{pref}' is unavailable on {sys.platform}"
            )
        return cap

    if pref == "windows-job-object":
        cap = backends["windows-job-object"]
        if not cap.available:
            raise ExecutionSecurityError(
                f"requested backend 'windows-job-object' is unavailable on {sys.platform}"
            )
        if policy.require_sandbox:
            raise ExecutionSecurityError(
                "isolated sandbox is required by policy, and 'windows-job-object' "
                "provides process/resource bounds only (no isolated backend); "
                "refusing unisolated execution"
            )
        return cap

    if pref == "none":
        if policy.require_sandbox:
            raise ExecutionSecurityError(
                "isolated sandbox is required by policy, which conflicts with "
                "preferred_sandbox='none' (no isolated backend); refusing unisolated execution"
            )
        return backends["restricted-direct"]

    for name in _ISOLATED_BACKENDS:
        if backends[name].available:
            return backends[name]

    if policy.require_sandbox:
        raise ExecutionSecurityError(
            "isolated sandbox is required by policy, but no isolated backend "
            "(bwrap/firejail/podman/sandbox-exec) is available on this system; "
            "refusing unisolated execution"
        )

    if backends["windows-job-object"].available:
        return backends["windows-job-object"]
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
    if backend.name == "podman":
        cmd = ["podman", "run", "--rm"]
        if not policy.allow_network_in_sandbox:
            cmd.append("--network=none")
        cmd.extend(
            [
                "--read-only",
                "-v",
                f"{root}:{root}:ro",
                "--tmpfs",
                "/tmp",
                "-w",
                str(root),
            ]
        )
        if policy.writable_work_dir is not None:
            cmd.extend(["-v", f"{policy.writable_work_dir}:{policy.writable_work_dir}:rw"])
        if policy.max_memory_mb is not None:
            cmd.extend(["--memory", f"{int(policy.max_memory_mb)}m"])
        image = os.environ.get("CTXPROOF_SANDBOX_IMAGE", "").strip() or "python:3-slim"
        cmd.extend(["--pull=never", image, *argv])
        return cmd
    if backend.name == "sandbox-exec":
        profile = _SEATBELT_READONLY_PROFILE
        if policy.allow_network_in_sandbox:
            profile += "(allow network*)"
        if policy.writable_work_dir is not None:
            safe_dir = str(policy.writable_work_dir).replace("\\", "\\\\").replace('"', '\\"')
            profile += f'(allow file-write* (subpath "{safe_dir}"))'
        return ["sandbox-exec", "-p", profile, "--", *argv]
    return list(argv)


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


@dataclass
class _WindowsJobHandle:
    """Managed Win32 Job Object handle closed when execution ends."""

    handle: int
    kernel32: Any

    def close(self) -> None:
        if self.handle:
            try:
                self.kernel32.CloseHandle(self.handle)
            except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
                pass
            self.handle = 0


def _configure_kernel32_fn(fn: Any, argtypes: list[Any], restype: Any) -> None:
    if type(fn).__name__ == "_FuncPtr":
        fn.argtypes = argtypes
        fn.restype = restype


def _get_kernel32() -> Any | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    kernel32 = getattr(windll, "kernel32", None)
    if kernel32 is None:
        return None
    _configure_kernel32_fn(kernel32.CreateJobObjectW, [ctypes.c_void_p, ctypes.c_wchar_p], ctypes.c_void_p)
    _configure_kernel32_fn(
        kernel32.SetInformationJobObject,
        [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32],
        ctypes.c_int,
    )
    _configure_kernel32_fn(
        kernel32.AssignProcessToJobObject,
        [ctypes.c_void_p, ctypes.c_void_p],
        ctypes.c_int,
    )
    _configure_kernel32_fn(
        kernel32.OpenProcess,
        [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32],
        ctypes.c_void_p,
    )
    _configure_kernel32_fn(kernel32.CloseHandle, [ctypes.c_void_p], ctypes.c_int)
    return kernel32


def _create_windows_job(
    *,
    max_memory_mb: int | None = None,
    max_cpu_seconds: int | None = None,
) -> _WindowsJobHandle | None:
    kernel32 = _get_kernel32()
    if kernel32 is None:
        return None
    try:
        job_handle = kernel32.CreateJobObjectW(None, None)
        if not job_handle:
            raise OSError("CreateJobObjectW failed")
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        return None

    try:
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limit_flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if max_memory_mb is not None:
            limit_bytes = int(max_memory_mb) * 1024 * 1024
            limit_flags |= _JOB_OBJECT_LIMIT_PROCESS_MEMORY | _JOB_OBJECT_LIMIT_JOB_MEMORY
            info.ProcessMemoryLimit = limit_bytes
            info.JobMemoryLimit = limit_bytes
        if max_cpu_seconds is not None:
            limit_flags |= _JOB_OBJECT_LIMIT_JOB_TIME
            info.BasicLimitInformation.PerJobUserTimeLimit = int(max_cpu_seconds) * 10_000_000
        info.BasicLimitInformation.LimitFlags = limit_flags

        ok = kernel32.SetInformationJobObject(
            job_handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            raise OSError("SetInformationJobObject failed")
        return _WindowsJobHandle(handle=job_handle, kernel32=kernel32)
    except (OSError, AttributeError, ValueError, OverflowError, ctypes.ArgumentError):
        try:
            kernel32.CloseHandle(job_handle)
        except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
            pass
        return None


def _assign_windows_job(job: _WindowsJobHandle | None, proc: subprocess.Popen[bytes]) -> bool:
    if job is None or not job.handle:
        return False
    kernel32 = job.kernel32
    opened_handle = None
    try:
        raw_handle = getattr(proc, "_handle", None)
        if isinstance(raw_handle, int) and not isinstance(raw_handle, bool):
            proc_handle: object = int(raw_handle)
        else:
            pid = getattr(proc, "pid", None)
            if isinstance(pid, int) and not isinstance(pid, bool):
                opened_handle = kernel32.OpenProcess(
                    _PROCESS_SET_QUOTA | _PROCESS_TERMINATE,
                    False,
                    pid,
                )
                if not opened_handle:
                    raise OSError("OpenProcess failed")
                proc_handle = opened_handle
            elif type(kernel32.AssignProcessToJobObject).__name__ != "_FuncPtr":
                proc_handle = raw_handle
            else:
                raise OSError("subprocess handle unavailable")

        ok = kernel32.AssignProcessToJobObject(job.handle, proc_handle)
        if not ok:
            raise OSError("AssignProcessToJobObject failed")
        return True
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        return False
    finally:
        if opened_handle:
            try:
                kernel32.CloseHandle(opened_handle)
            except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
                pass


def _set_posix_rlimit(res_kind: int, requested: int) -> None:
    if resource is None:
        return
    new_soft = requested
    new_hard = requested
    try:
        limits = resource.getrlimit(res_kind)
        if isinstance(limits, tuple) and len(limits) == 2:
            _, cur_hard = limits
            rlim_inf = getattr(resource, "RLIM_INFINITY", -1)
            if isinstance(cur_hard, int) and cur_hard != rlim_inf and cur_hard >= 0:
                new_hard = min(requested, cur_hard)
                new_soft = min(requested, new_hard)
    except (OSError, ValueError, TypeError):
        pass
    try:
        resource.setrlimit(res_kind, (new_soft, new_hard))
    except (OSError, ValueError):
        pass


def _make_posix_preexec(
    max_cpu_seconds: int | None,
    max_memory_mb: int | None,
) -> Callable[[], None] | None:
    if resource is None or (max_cpu_seconds is None and max_memory_mb is None):
        return None

    def _apply_limits() -> None:
        if max_cpu_seconds is not None and hasattr(resource, "RLIMIT_CPU"):
            _set_posix_rlimit(resource.RLIMIT_CPU, int(max_cpu_seconds))
        if max_memory_mb is not None and hasattr(resource, "RLIMIT_AS"):
            _set_posix_rlimit(resource.RLIMIT_AS, int(max_memory_mb) * 1024 * 1024)

    return _apply_limits


def _validate_resource_bounds(policy: ExecutionPolicy) -> None:
    if policy.max_memory_mb is not None and (
        isinstance(policy.max_memory_mb, bool)
        or not isinstance(policy.max_memory_mb, int)
        or policy.max_memory_mb < 1
    ):
        raise ExecutionSecurityError("max_memory_mb must be a positive integer")
    if policy.max_cpu_seconds is not None and (
        isinstance(policy.max_cpu_seconds, bool)
        or not isinstance(policy.max_cpu_seconds, int)
        or policy.max_cpu_seconds < 1
    ):
        raise ExecutionSecurityError("max_cpu_seconds must be a positive integer")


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
    _validate_resource_bounds(policy)
    argv = validate_command(command, root, policy)
    backend = select_backend(policy)
    timeout = max(1, min(MAX_TIMEOUT_SECONDS, int(policy.timeout_seconds)))
    cap = max(1024, int(policy.max_output_bytes))
    secrets = list(env_secrets) if env_secrets is not None else secret_values_from_env()
    wrapped = _wrap_command(argv, root, backend, policy)
    effective_network_restricted = backend.network_restricted and not policy.allow_network_in_sandbox

    with tempfile.TemporaryDirectory(prefix="ctxproof-exec-") as sandbox_tmp:
        tmp_path = Path(sandbox_tmp)
        env = build_sanitized_env(allowlist=policy.env_allowlist, temp_dir=tmp_path)
        started = time.perf_counter()
        timed_out = False
        exit_code: int | None = None
        job_object_attached = False
        rlimits_configured = False

        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            popen_kwargs: dict[str, object] = {
                "cwd": str(root),
                "stdin": subprocess.DEVNULL,
                "stdout": out_f,
                "stderr": err_f,
                "shell": False,
                "env": env,
            }
            win_job: _WindowsJobHandle | None = None
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                if (
                    backend.name == "windows-job-object"
                    or policy.max_memory_mb is not None
                    or policy.max_cpu_seconds is not None
                ):
                    win_job = _create_windows_job(
                        max_memory_mb=policy.max_memory_mb,
                        max_cpu_seconds=policy.max_cpu_seconds,
                    )
            else:
                popen_kwargs["start_new_session"] = True
                mem_limit = None if backend.name == "podman" else policy.max_memory_mb
                preexec = _make_posix_preexec(policy.max_cpu_seconds, mem_limit)
                if preexec is not None:
                    popen_kwargs["preexec_fn"] = preexec
                    rlimits_configured = True

            try:
                proc = subprocess.Popen(wrapped, **popen_kwargs)  # type: ignore[arg-type]
                if win_job is not None:
                    job_object_attached = _assign_windows_job(win_job, proc)
                    if not job_object_attached:
                        win_job.close()
                try:
                    exit_code = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _terminate_process_tree(proc)
            finally:
                if win_job is not None:
                    win_job.close()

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
            network_restricted=effective_network_restricted,
            env_allowlisted=True,
            timeout_seconds=timeout,
            max_output_bytes=cap,
            max_memory_mb=policy.max_memory_mb,
            max_cpu_seconds=policy.max_cpu_seconds,
            job_object_attached=job_object_attached,
            rlimits_configured=rlimits_configured,
        )


def sanitize_single_line(text: str) -> str:
    """Normalize captured text for safe single-line terminal or summary display."""

    return clean_inline(_ANSI_ESCAPE_RE.sub("", text))
