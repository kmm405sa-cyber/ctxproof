"""Claude Code Stop hook integration: passive verification and loop-safe gating."""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from .agent import ContractError, load_contract, verify_contract
from .budgets import DEFAULT_BUDGET, ResourceLimitError, parse_json_bounded
from .config import Config, ConfigError, load_config
from .execsec import redact_secrets, secret_values_from_env
from .gitio import find_repo_root
from .paths import has_unsafe_path_shape, is_reparse_or_symlink, posix, repo_path
from .policy import TrustedPolicy
from .profiles import ProfileError, validate_fail_on
from .scanner import scan
from .textsafe import clean_inline

MAX_HOOK_PAYLOAD_BYTES = DEFAULT_BUDGET.max_config_bytes
MAX_REASON_LENGTH = 600
DEFAULT_HOOK_COMMAND = "ctxproof hook claude-stop --verify-message"
DEFAULT_HOOK_TIMEOUT = 30
_STATE_FILE_MAX_BYTES = 4096
_SAFE_SESSION_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_NL_BLOCKING_STATUSES = frozenset(
    {"failed", "refuted", "contradicted", "contradiction", "fail", "block", "error"}
)


class HookError(ConfigError):
    """Raised when Claude Code hook input, path containment, or settings fail validation."""


@dataclass(frozen=True)
class HookDecision:
    """Deterministic outcome returned by the Claude Code Stop hook evaluator."""

    decision: str  # "approve" | "block"
    reason: str
    blocked_count: int
    findings_count: int
    contract_verdict: str | None
    nl_status: str | None
    rot_count: int
    exit_code: int

    def to_claude_json(self) -> dict[str, object]:
        """Return the JSON payload expected by Claude Code's Stop hook protocol."""

        if self.decision == "block":
            return {"decision": "block", "reason": self.reason}
        return {}

    def to_dict(self) -> dict[str, object]:
        """Return the full structured decision dictionary for diagnostics or tests."""

        return {
            "decision": self.decision,
            "reason": self.reason,
            "blocked_count": self.blocked_count,
            "findings_count": self.findings_count,
            "contract_verdict": self.contract_verdict,
            "nl_status": self.nl_status,
            "rot_count": self.rot_count,
            "exit_code": self.exit_code,
        }


def _sanitize_reason(text: str, *, max_len: int = MAX_REASON_LENGTH) -> str:
    secrets = secret_values_from_env()
    cleaned = clean_inline(redact_secrets(text, extra_secrets=secrets))
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def parse_claude_hook_payload(payload: dict[str, object] | str) -> dict[str, object]:
    """Parse and validate a bounded Claude Code hook payload."""

    if isinstance(payload, dict):
        return dict(payload)
    if not isinstance(payload, str):
        raise HookError("Claude Stop hook payload must be a JSON object or string")
    if not payload.strip():
        return {}
    try:
        parsed = parse_json_bounded(
            payload,
            max_bytes=MAX_HOOK_PAYLOAD_BYTES,
            max_depth=DEFAULT_BUDGET.max_json_depth,
            label="Claude Stop hook payload",
        )
    except ResourceLimitError as exc:
        raise HookError(str(exc)) from exc
    if not isinstance(parsed, dict):
        raise HookError("Claude Stop hook payload must be a JSON object")
    return parsed


def read_claude_hook_stdin(
    stream: IO[str] | None = None,
    *,
    max_bytes: int = MAX_HOOK_PAYLOAD_BYTES,
) -> dict[str, object]:
    """Read bounded JSON from stdin for the Claude Code Stop hook."""

    src = sys.stdin if stream is None else stream
    chunks: list[str] = []
    total_chars = 0
    while True:
        chunk = src.read(65536)
        if not chunk:
            break
        total_chars += len(chunk)
        if total_chars > max_bytes:
            raise HookError(f"Claude Stop hook stdin exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    raw = "".join(chunks)
    if len(raw.encode("utf-8", errors="replace")) > max_bytes:
        raise HookError(f"Claude Stop hook stdin exceeds {max_bytes} byte limit")
    return parse_claude_hook_payload(raw)


def _is_absolute_or_drive(raw_path: str) -> bool:
    if raw_path.startswith(("/", "\\")):
        return True
    if len(raw_path) >= 2 and raw_path[1] == ":":
        return True
    return Path(raw_path).is_absolute()


def _validate_contained_cwd(root: Path, raw_cwd: str) -> Path:
    """Ensure ``raw_cwd`` stays inside ``root`` without escaping via traversal or symlinks."""

    if "\0" in raw_cwd or "\r" in raw_cwd or "\n" in raw_cwd:
        raise HookError("hook payload 'cwd' contains forbidden control characters")
    trimmed = raw_cwd.strip()
    if not trimmed or trimmed in {".", "./"}:
        return root
    root_real = os.path.realpath(root)

    if not _is_absolute_or_drive(trimmed):
        normalized = posix(trimmed)
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if not normalized or normalized == ".":
            return root
        contained = repo_path(root, normalized)
        if contained is None or not contained.is_dir():
            raise HookError(f"hook cwd escapes repository or is not a directory: {clean_inline(trimmed)}")
        return contained

    candidate = Path(trimmed)
    if is_reparse_or_symlink(candidate):
        raise HookError("hook cwd cannot be a symlink or junction")
    try:
        cwd_real = os.path.realpath(candidate)
        if os.path.normcase(os.path.commonpath([root_real, cwd_real])) != os.path.normcase(root_real):
            raise HookError(f"hook cwd escapes repository root: {clean_inline(trimmed)}")
    except ValueError as exc:
        raise HookError(f"hook cwd escapes repository root: {clean_inline(trimmed)}") from exc

    # If candidate shares a lexical prefix with root, also verify intermediate components.
    for anchor in (root, Path(root_real)):
        try:
            lexical_rel = candidate.relative_to(anchor).as_posix()
        except ValueError:
            continue
        if lexical_rel and lexical_rel != ".":
            if repo_path(anchor, lexical_rel) is None:
                raise HookError("hook cwd traverses an unsafe link inside repository")

    if os.path.normcase(cwd_real) != os.path.normcase(root_real):
        rel = posix(os.path.relpath(cwd_real, root_real))
        if repo_path(Path(root_real), rel) is None:
            raise HookError(f"hook cwd escapes repository root: {clean_inline(trimmed)}")

    if not Path(cwd_real).is_dir():
        raise HookError(f"hook cwd is not an existing directory: {clean_inline(trimmed)}")
    return Path(cwd_real)


def _resolve_repo_root(root: Path | None, raw_cwd: object) -> Path:
    if raw_cwd is not None and not isinstance(raw_cwd, str):
        raise HookError("hook payload 'cwd' must be a string")
    cwd_str = raw_cwd if isinstance(raw_cwd, str) else ""

    if root is not None:
        if not root.exists() or not root.is_dir():
            raise HookError(f"repository root does not exist or is not a directory: {root}")
        if cwd_str.strip():
            _validate_contained_cwd(root, cwd_str)
        return root

    if cwd_str.strip():
        if "\0" in cwd_str or "\r" in cwd_str or "\n" in cwd_str:
            raise HookError("hook payload 'cwd' contains forbidden control characters")
        cwd_path = Path(cwd_str.strip())
        if is_reparse_or_symlink(cwd_path):
            raise HookError("hook cwd cannot be a symlink or junction")
        repo_root = find_repo_root(cwd_path)
        _validate_contained_cwd(repo_root, cwd_str)
        return repo_root

    return find_repo_root(Path.cwd())


def _hooks_state_dir() -> Path:
    return Path(tempfile.gettempdir()) / "ctxproof" / "hooks"


def _session_state_file(repo_root: Path, session_id: str) -> Path:
    state_dir = _hooks_state_dir()
    cleaned = _SAFE_SESSION_RE.sub("_", session_id.strip()).strip("._-")
    if not cleaned:
        cleaned = "session"
    cleaned = cleaned[:48]
    repo_real = os.path.normcase(os.path.realpath(repo_root))
    digest = hashlib.sha256(f"{repo_real}\0{session_id}".encode("utf-8", errors="replace")).hexdigest()[:16]
    return state_dir / f"{cleaned}-{digest}.json"


def _read_session_state(state_file: Path) -> tuple[int, bool]:
    try:
        state_dir = state_file.parent
        if is_reparse_or_symlink(state_dir) or is_reparse_or_symlink(state_file):
            return 0, False
        if not state_file.is_file():
            return 0, False
        if state_file.stat().st_size > _STATE_FILE_MAX_BYTES:
            return 0, False
        raw = state_file.read_text(encoding="utf-8", errors="replace")
        data = parse_json_bounded(raw, max_bytes=_STATE_FILE_MAX_BYTES, max_depth=8, label="hook state")
    except (OSError, ResourceLimitError):
        return 0, False
    if not isinstance(data, dict):
        return 0, False
    count = data.get("blocked_count", 0)
    downgraded = bool(data.get("downgraded", False))
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        return 0, False
    return count, downgraded


def _write_session_state(state_file: Path, *, blocked_count: int, downgraded: bool) -> None:
    try:
        state_dir = state_file.parent
        state_dir.mkdir(parents=True, exist_ok=True)
        if is_reparse_or_symlink(state_dir) or is_reparse_or_symlink(state_file):
            return
        payload = {"blocked_count": blocked_count, "downgraded": downgraded}
        state_file.write_text(
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    except OSError:
        return


def _call_optional_fn(fn: Any, *, repo_root: Path, message_text: str | None = None, config: Config | None = None, report: Any = None) -> Any:
    """Invoke an optional companion module function across minor signature variations."""

    try:
        sig = inspect.signature(fn)
        params = sig.parameters
    except (TypeError, ValueError):
        params = {}

    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    param_names = list(params.keys())

    kwargs: dict[str, Any] = {}
    if "root" in params or has_var_kw:
        kwargs["root"] = repo_root
    elif "repo_root" in params:
        kwargs["repo_root"] = repo_root
    if report is not None and ("report" in params or has_var_kw):
        kwargs["report"] = report
    if config is not None and ("config" in params or has_var_kw):
        kwargs["config"] = config

    if message_text is not None:
        if param_names and param_names[0] in {"root", "repo_root"}:
            kwargs.pop(param_names[0], None)
            if "text" in params:
                kwargs["text"] = message_text
            elif "message" in params:
                kwargs["message"] = message_text
            else:
                return fn(repo_root, message_text, **kwargs)
            return fn(repo_root, **kwargs)
        return fn(message_text, **kwargs)

    if param_names and param_names[0] in {"root", "repo_root"}:
        kwargs.pop(param_names[0], None)
        return fn(repo_root, **kwargs)
    return fn(**kwargs)


def _run_nl_verification(
    message_text: str,
    *,
    repo_root: Path,
    report: Any,
) -> tuple[str | None, str | None]:
    """Optionally verify natural-language assistant claims without failing if module is absent."""

    if not message_text.strip():
        return None, None
    try:
        nl_claims = importlib.import_module(".nl_claims", package=__package__ or "ctxproof")
    except ImportError:
        return "unavailable", None

    verify_fn = getattr(nl_claims, "verify_natural_language_claims", None)
    if not callable(verify_fn):
        return "unavailable", None

    result = _call_optional_fn(verify_fn, repo_root=repo_root, message_text=message_text, report=report)
    status_raw: object = None
    refuted_count = 0
    detail = ""
    if isinstance(result, dict):
        status_raw = result.get("status") or result.get("verdict") or result.get("state")
        refuted_count = int(result.get("refuted_count", result.get("contradicted_count", 0)) or 0)
        detail = str(result.get("reason") or result.get("summary") or "")
        if result.get("passed") is False and not status_raw:
            status_raw = "failed"
    elif result is not None:
        status_raw = (
            getattr(result, "status", None)
            or getattr(result, "verdict", None)
            or getattr(result, "effective_state", None)
        )
        refuted_count = int(
            getattr(result, "refuted_count", getattr(result, "contradicted_count", 0)) or 0
        )
        detail = str(getattr(result, "reason", getattr(result, "summary", "")) or "")
        if getattr(result, "passed", None) is False and not status_raw:
            status_raw = "failed"

    status = str(status_raw).strip().lower() if status_raw is not None else "checked"
    if status in _NL_BLOCKING_STATUSES or refuted_count > 0:
        msg = f"assistant message claims {status}" + (f": {detail}" if detail else "")
        return status, msg
    return status, None


def _run_context_rot_check(
    *,
    repo_root: Path,
    config: Config,
    report: Any,
) -> tuple[int, str | None]:
    """Optionally check repository context rot without failing if module is absent."""

    try:
        context_rot = importlib.import_module(".context_rot", package=__package__ or "ctxproof")
    except ImportError:
        return 0, None

    detect_fn = getattr(context_rot, "detect_context_rot", None)
    if not callable(detect_fn):
        return 0, None

    result = _call_optional_fn(detect_fn, repo_root=repo_root, config=config, report=report)
    rot_count = 0
    summary = ""
    if isinstance(result, int) and not isinstance(result, bool):
        rot_count = max(0, result)
    elif isinstance(result, (list, tuple)):
        rot_count = len(result)
    elif isinstance(result, dict):
        items = result.get("items") or result.get("findings") or result.get("rot_items")
        if isinstance(items, (list, tuple)):
            rot_count = len(items)
        else:
            rot_count = max(0, int(result.get("rot_count", result.get("count", 0)) or 0))
        summary = str(result.get("summary") or result.get("reason") or "")
    elif result is not None:
        items = getattr(result, "items", None) or getattr(result, "findings", None) or getattr(result, "issues", None)
        if isinstance(items, (list, tuple)):
            rot_count = len(items)
        else:
            rot_count = max(0, int(getattr(result, "rot_count", getattr(result, "count", 0)) or 0))
        summary = str(getattr(result, "summary", getattr(result, "reason", "")) or "")

    if rot_count > 0:
        msg = f"{rot_count} context-rot issue(s)" + (f" ({summary})" if summary else "")
        return rot_count, msg
    return 0, None


def _summarize_scan_issues(report) -> list[str]:
    issues: list[str] = []
    blocking = [f for f in report.findings if report.failed_for_threshold(f)]
    if blocking:
        sample = "; ".join(
            f"{f.rule} ({f.file or 'repository'}{f':{f.line}' if f.line else ''}): {f.title} — fix: {f.fix}"
            for f in blocking[:3]
        )
        more = f" (+{len(blocking) - 3} more)" if len(blocking) > 3 else ""
        issues.append(f"{len(blocking)} blocking finding(s): {sample}{more}")
    if report.policy_failed:
        pol_info = report.analysis.get("policy") if isinstance(report.analysis, dict) else None
        violations = pol_info.get("violations") if isinstance(pol_info, dict) else None
        if isinstance(violations, list) and violations:
            first = violations[0]
            v_msg = first.get("message") if isinstance(first, dict) else str(first)
            issues.append(f"{len(violations)} policy violation(s): {v_msg}")
        else:
            issues.append("trusted policy check failed")
    return issues


def evaluate_claude_stop_hook(
    payload: dict[str, object] | str,
    *,
    root: Path | None = None,
    config: Config | None = None,
    contract_path: str | None = None,
    policy: TrustedPolicy | None = None,
    verify_message: bool = False,
    check_rot: bool = False,
    fail_on: str = "error",
    max_blocks: int = 2,
) -> HookDecision:
    """Evaluate a Claude Code Stop hook request deterministically and safely."""

    try:
        resolved_fail_on = validate_fail_on(fail_on)
    except ProfileError as exc:
        raise HookError(str(exc)) from exc

    if isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or max_blocks < 0:
        raise HookError("max_blocks must be a non-negative integer")

    data = parse_claude_hook_payload(payload)

    raw_sid = data.get("session_id")
    if raw_sid is not None and not isinstance(raw_sid, str):
        raise HookError("hook payload 'session_id' must be a string")
    session_id = raw_sid.strip() if isinstance(raw_sid, str) and raw_sid.strip() else "default"

    raw_active = data.get("stop_hook_active", False)
    if not isinstance(raw_active, bool):
        raise HookError("hook payload 'stop_hook_active' must be a boolean")
    stop_hook_active = raw_active

    raw_msg = data.get("last_assistant_message", "")
    if raw_msg is not None and not isinstance(raw_msg, str):
        raise HookError("hook payload 'last_assistant_message' must be a string")
    last_message = raw_msg or ""

    repo_root = _resolve_repo_root(root, data.get("cwd"))
    resolved_config = config if config is not None else load_config(repo_root)

    report = scan(
        repo_root,
        resolved_config,
        fail_on=resolved_fail_on,
        policy=policy,
    )

    blocking_reasons = _summarize_scan_issues(report)

    contract_verdict: str | None = None
    if contract_path is not None:
        normalized_contract = posix(contract_path.strip())
        while normalized_contract.startswith("./"):
            normalized_contract = normalized_contract[2:]
        contained_contract = repo_path(repo_root, normalized_contract)
        if contained_contract is None:
            raise HookError(f"contract path escapes repository or is unsafe: {clean_inline(contract_path)}")
        contract = load_contract(contained_contract)
        verification = verify_contract(
            repo_root,
            contract,
            report,
            run_checks=False,
            policy=policy,
        )
        contract_verdict = verification.verdict
        if contract_verdict != "verified" and resolved_fail_on != "never":
            bad_claims = [c for c in verification.claims if c.required and c.status != "verified"]
            sample_claim = f" ({bad_claims[0].id}: {bad_claims[0].reason})" if bad_claims else ""
            blocking_reasons.append(f"contract verdict={contract_verdict}{sample_claim}")

    nl_status: str | None = None
    if verify_message:
        nl_status, nl_issue = _run_nl_verification(
            last_message,
            repo_root=repo_root,
            report=report,
        )
        if nl_issue and resolved_fail_on != "never":
            blocking_reasons.append(nl_issue)

    rot_count = 0
    if check_rot:
        rot_count, rot_issue = _run_context_rot_check(
            repo_root=repo_root,
            config=resolved_config,
            report=report,
        )
        if rot_issue and resolved_fail_on != "never":
            blocking_reasons.append(rot_issue)

    findings_count = len(report.findings)
    state_file = _session_state_file(repo_root, session_id)
    stored_blocks, prev_downgraded = _read_session_state(state_file)
    if not stop_hook_active and prev_downgraded:
        stored_blocks = 0

    if not blocking_reasons:
        _write_session_state(state_file, blocked_count=0, downgraded=False)
        reason = _sanitize_reason(
            f"ctxproof verified: {findings_count} finding(s), 0 blocking issues (fail_on={resolved_fail_on})."
        )
        return HookDecision(
            decision="approve",
            reason=reason,
            blocked_count=0,
            findings_count=findings_count,
            contract_verdict=contract_verdict,
            nl_status=nl_status,
            rot_count=rot_count,
            exit_code=0,
        )

    issues_summary = "; ".join(blocking_reasons)

    if stop_hook_active and stored_blocks >= max_blocks:
        _write_session_state(state_file, blocked_count=stored_blocks, downgraded=True)
        note = (
            f"Loop guard: downgraded to approve after {stored_blocks} consecutive block(s) "
            f"(max_blocks={max_blocks}, stop_hook_active=true). Remaining issues: {issues_summary}"
        )
        return HookDecision(
            decision="approve",
            reason=_sanitize_reason(note),
            blocked_count=stored_blocks,
            findings_count=findings_count,
            contract_verdict=contract_verdict,
            nl_status=nl_status,
            rot_count=rot_count,
            exit_code=0,
        )

    new_blocked_count = stored_blocks + 1
    _write_session_state(state_file, blocked_count=new_blocked_count, downgraded=False)
    block_reason = _sanitize_reason(
        f"ctxproof blocked completion ({new_blocked_count}/{max_blocks}): {issues_summary}"
    )
    return HookDecision(
        decision="block",
        reason=block_reason,
        blocked_count=new_blocked_count,
        findings_count=findings_count,
        contract_verdict=contract_verdict,
        nl_status=nl_status,
        rot_count=rot_count,
        exit_code=0,
    )


def generate_claude_hook_config(
    *,
    command: str = DEFAULT_HOOK_COMMAND,
    timeout: int = DEFAULT_HOOK_TIMEOUT,
) -> dict[str, object]:
    """Generate a Claude Code settings snippet registering ctxproof's Stop hook."""

    if not isinstance(command, str) or not command.strip():
        raise HookError("hook command must be a non-empty string")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 300):
        raise HookError("hook timeout must be an integer between 1 and 300 seconds")
    cleaned_cmd = clean_inline(command)
    if not cleaned_cmd:
        raise HookError("hook command must be a non-empty string")
    return {
        "hooks": {
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": cleaned_cmd,
                            "timeout": timeout,
                        }
                    ]
                }
            ]
        }
    }


def _has_stop_hook_command(stop_entries: list[object], command: str) -> bool:
    for entry in stop_entries:
        if not isinstance(entry, dict):
            continue
        inner = entry.get("hooks")
        if not isinstance(inner, list):
            continue
        for item in inner:
            if (
                isinstance(item, dict)
                and item.get("type") == "command"
                and item.get("command") == command
            ):
                return True
    return False


def install_claude_hook(
    root: Path,
    *,
    apply: bool = False,
    target_rel: str = ".claude/settings.local.json",
    command: str = DEFAULT_HOOK_COMMAND,
) -> dict[str, object]:
    """Preview or safely merge the ctxproof Stop hook into a repository Claude settings file."""

    if not root.exists() or not root.is_dir():
        raise HookError(f"repository root does not exist or is not a directory: {root}")
    if not isinstance(target_rel, str) or not target_rel.strip():
        raise HookError("target_rel must be a non-empty repository-relative path")

    normalized_rel = posix(target_rel.strip())
    while normalized_rel.startswith("./"):
        normalized_rel = normalized_rel[2:]
    if has_unsafe_path_shape(normalized_rel):
        raise HookError(f"target_rel is not a safe repository-relative path: {clean_inline(target_rel)}")

    target = repo_path(root, normalized_rel)
    if target is None:
        raise HookError(f"target_rel escapes repository or follows an unsafe link: {clean_inline(target_rel)}")
    if is_reparse_or_symlink(target):
        raise HookError(f"target settings file cannot be a symlink or junction: {normalized_rel}")

    existing: dict[str, object] = {}
    if target.exists():
        if not target.is_file():
            raise HookError(f"target settings path is not a regular file: {normalized_rel}")
        try:
            if target.stat().st_size > MAX_HOOK_PAYLOAD_BYTES:
                raise HookError(f"target settings file exceeds {MAX_HOOK_PAYLOAD_BYTES} byte limit")
            raw_text = target.read_text(encoding="utf-8")
            parsed = parse_json_bounded(
                raw_text,
                max_bytes=MAX_HOOK_PAYLOAD_BYTES,
                max_depth=DEFAULT_BUDGET.max_json_depth,
                label=normalized_rel,
            )
        except (OSError, UnicodeDecodeError, ResourceLimitError) as exc:
            raise HookError(f"cannot read existing settings file {normalized_rel}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise HookError(f"existing settings file {normalized_rel} must be a JSON object")
        existing = dict(parsed)

    snippet = generate_claude_hook_config(command=command)
    cleaned_cmd = str(snippet["hooks"]["Stop"][0]["hooks"][0]["command"])  # type: ignore[index]

    raw_hooks = existing.get("hooks", {})
    if raw_hooks is None:
        raw_hooks = {}
    if not isinstance(raw_hooks, dict):
        raise HookError(f"{normalized_rel}: 'hooks' must be a JSON object")
    hooks_section = dict(raw_hooks)

    raw_stop = hooks_section.get("Stop", [])
    if raw_stop is None:
        raw_stop = []
    if not isinstance(raw_stop, list):
        raise HookError(f"{normalized_rel}: 'hooks.Stop' must be a JSON array")
    stop_entries = list(raw_stop)

    already_installed = _has_stop_hook_command(stop_entries, cleaned_cmd)
    if not already_installed:
        stop_entries.append(snippet["hooks"]["Stop"][0])  # type: ignore[index]

    merged = dict(existing)
    hooks_section["Stop"] = stop_entries
    merged["hooks"] = hooks_section

    if apply and not already_installed:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            verified_target = repo_path(root, normalized_rel)
            if verified_target is None or is_reparse_or_symlink(verified_target):
                raise HookError(f"target path failed containment check before write: {normalized_rel}")
            verified_target.write_text(
                json.dumps(merged, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        except OSError as exc:
            raise HookError(f"cannot write settings file {normalized_rel}: {exc}") from exc

    return {
        "applied": bool(apply),
        "changed": not already_installed,
        "already_installed": already_installed,
        "target": normalized_rel,
        "path": str(target),
        "config": merged,
    }
