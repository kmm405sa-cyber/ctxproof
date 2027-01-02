"""Deterministic context rot detection across docs, instructions, manifests, and symbols."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from . import astpy
from .catalog import RULES, SEVERITY_ORDER
from .context import Context
from .gitio import collect_changes, list_repo_files
from .model import ChangeSet
from .paths import is_code_path, is_doc_path, is_excluded, is_historical_doc, is_test_path, posix, repo_path, safe_read_bytes, suffix
from .rules.documentation import defined_symbols_in_text, supports_symbol_extraction
from .textsafe import clean_inline

if TYPE_CHECKING:
    from .config import Config
    from .symbol_map import SymbolMap

ROT_SCHEMA_VERSION = 1

_DOC_AND_INSTRUCTION_BASENAMES: frozenset[str] = frozenset(
    {
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".clinerules",
        ".roorules",
        ".github/copilot-instructions.md",
    }
)
_SUPPORTED_PATH_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".java",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".sh",
        ".ps1",
        ".lua",
        ".luau",
        ".sql",
        ".md",
        ".mdx",
        ".toml",
        ".json",
        ".yml",
        ".yaml",
    }
)
_IGNORED_PREFIXES = (
    "http:",
    "https:",
    "mailto:",
    "file:",
    "a/",
    "b/",
    "path/to/",
    "your/",
    "example/",
    "examples/sample-",
    "/",
    "~/",
    "./",
    "dist/",
    "build/",
)
_BACKTICK_RE = re.compile(r"`([^`\r\n]{3,180})`")
_CALL_SIGNATURE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(([^()\r\n]{0,120})\)")
_SCRIPT_CMD_RE = re.compile(r"\b(?:npm\s+run\s+|pnpm\s+(?:run\s+)?|yarn\s+|make\s+)([A-Za-z0-9_:-]{2,64})\b")
_VERSION_PIN_RE = re.compile(r"\bctxproof\s*(?:==|v)([0-9]+\.[0-9]+\.[0-9]+)\b")
_PY_VERSION_ATTR_RE = re.compile(r"""__version__\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]""")
_PYPROJECT_VER_RE = re.compile(r"""^\s*version\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]""", re.MULTILINE)
_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


@dataclass(frozen=True)
class RotIssue:
    """A single context rot or stale documentation/instruction inconsistency."""

    rule: str
    severity: str
    file: str
    line: int | None
    target: str
    message: str
    fix: str

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "target": self.target,
            "message": self.message,
            "fix": self.fix,
        }

    def sort_key(self) -> tuple[int, str, str, int, str]:
        return (
            -SEVERITY_ORDER.get(self.severity, 0),
            self.rule,
            self.file,
            self.line or 0,
            self.message,
        )


@dataclass(frozen=True)
class ContextRotReport:
    """Aggregated context rot verification output."""

    root: str
    scope: str
    issues: tuple[RotIssue, ...]
    counts: dict[str, int]
    files_checked: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": ROT_SCHEMA_VERSION,
            "root": self.root,
            "scope": self.scope,
            "files_checked": list(self.files_checked),
            "counts": dict(self.counts),
            "issues": [item.to_dict() for item in self.issues],
        }


_HISTORICAL_ROT_DOCS: frozenset[str] = frozenset(
    {
        "docs/report.md",
        "docs/security_audit_2_2.md",
        "docs/community/launch_drafts.md",
        "docs/engineering/v2_1_progress.md",
        "docs/engineering/v2_2_progress.md",
        "docs/engineering/baseline_audit_2_1.md",
        "docs/engineering/baseline_audit_2_2.md",
        "docs/release_notes_2_2.md",
    }
)
_CONVENTIONAL_AGENT_TARGETS: frozenset[str] = frozenset(
    {
        ".github/copilot-instructions.md",
        ".claude/settings.json",
        ".claude/settings.local.json",
    }
)


def _is_context_doc_or_instruction(rel: str, exclude: tuple[str, ...] = ()) -> bool:
    norm = posix(rel)
    if is_excluded(norm, exclude) or is_historical_doc(norm):
        return False
    low = norm.lower()
    if low in _DOC_AND_INSTRUCTION_BASENAMES or low.endswith(".cursor/rules/") or low.startswith(".cursor/rules/"):
        return True
    if low.endswith(("/agents.md", "/claude.md", "/gemini.md")):
        return True
    return is_doc_path(norm)


_COMMON_REPO_ROOTS: frozenset[str] = frozenset(
    {
        "src",
        "ctxproof",
        "docs",
        "scripts",
        "tests",
        "lib",
        "pkg",
        "cmd",
        "internal",
        "app",
        "examples",
        ".github",
    }
)


def _iter_prose_lines(text: str) -> list[tuple[int, str]]:
    """Return non-fenced lines as (1-based line, text) tuples."""
    fence_char: str | None = None
    fence_len = 0
    out: list[tuple[int, str]] = []
    for idx, raw in enumerate(text.split("\n"), start=1):
        line = raw[:-1] if raw.endswith("\r") else raw
        m = _FENCE_RE.match(line)
        if fence_char is not None:
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len and not line.strip()[len(m.group(1)):].strip():
                fence_char = None
                fence_len = 0
            continue
        if m:
            fence_char = m.group(1)[0]
            fence_len = len(m.group(1))
            continue
        out.append((idx, line))
    return out


def _read_repo_text(root: Path, rel: str, ctx: Context | None = None) -> str | None:
    if ctx is not None:
        return ctx.read_text(rel)
    data = safe_read_bytes(root, rel)
    if data is None or b"\0" in data[:8000]:
        return None
    return data.decode("utf-8", errors="replace")


def _extract_repo_path_candidate(token: str) -> str | None:
    cand = token.strip().strip("\"'")
    if not cand or " " in cand or "\t" in cand:
        return None
    low = cand.lower()
    if any(low.startswith(pref) for pref in _IGNORED_PREFIXES):
        return None
    if any(ch in cand for ch in "*?<>|${}[]()#"):
        return None
    if ":" in cand or "@" in cand or ".." in cand:
        return None
    if "/" not in cand:
        return None
    ext = suffix(cand)
    if ext not in _SUPPORTED_PATH_EXTS:
        return None
    return posix(cand)


def _known_python_arities(root: Path, files: list[str], ctx: Context | None) -> dict[str, tuple[int, int, str]]:
    """Map unique non-test Python function names -> (min_required_args, max_args, file)."""
    counts: dict[str, list[tuple[int, int, str]]] = {}
    for rel in files:
        if not rel.endswith((".py", ".pyi")) or is_test_path(rel):
            continue
        text = _read_repo_text(root, rel, ctx)
        if not text:
            continue
        parsed = astpy.parse_source(text)
        if parsed.tree is None:
            continue
        for node in parsed.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_") or len(node.name) < 4:
                    continue
                pos = len(node.args.posonlyargs) + len(node.args.args)
                req = pos - len(node.args.defaults)
                has_var = node.args.vararg is not None
                max_a = 999 if has_var else pos
                counts.setdefault(node.name, []).append((req, max_a, rel))
    unique: dict[str, tuple[int, int, str]] = {}
    for name, entries in counts.items():
        if len(entries) == 1:
            unique[name] = entries[0]
    return unique


def _current_repo_version(root: Path, repo_files_set: frozenset[str], ctx: Context | None) -> str | None:
    if "ctxproof/__init__.py" in repo_files_set:
        text = _read_repo_text(root, "ctxproof/__init__.py", ctx)
        if text:
            m = _PY_VERSION_ATTR_RE.search(text)
            if m:
                return m.group(1)
    if "pyproject.toml" in repo_files_set:
        text = _read_repo_text(root, "pyproject.toml", ctx)
        if text:
            m = _PYPROJECT_VER_RE.search(text)
            if m:
                return m.group(1)
    return None


def _read_manifest_scripts(root: Path, repo_files_set: frozenset[str], ctx: Context | None) -> tuple[set[str] | None, set[str] | None]:
    npm_scripts: set[str] | None = None
    make_targets: set[str] | None = None
    if "package.json" in repo_files_set:
        text = _read_repo_text(root, "package.json", ctx)
        if text:
            try:
                data = json.loads(text)
                if isinstance(data, dict) and isinstance(data.get("scripts"), dict):
                    npm_scripts = {str(k) for k in data["scripts"]}
            except (json.JSONDecodeError, OSError, TypeError, ValueError):
                npm_scripts = None
    if "Makefile" in repo_files_set:
        text = _read_repo_text(root, "Makefile", ctx)
        if text:
            targets = set()
            for line in text.splitlines():
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", line)
                if m and not m.group(1).startswith("."):
                    targets.add(m.group(1))
            make_targets = targets
    return npm_scripts, make_targets


def _collect_rot_issues(
    root: Path,
    *,
    ctx: Context | None,
    changes: ChangeSet | None,
    config: Config,
    full_repo: bool,
    symbol_map: SymbolMap | None = None,
) -> tuple[list[RotIssue], list[str]]:
    all_files = ctx.repo_files() if ctx is not None else list_repo_files(root)
    repo_set = frozenset(all_files)
    dirs_set: set[str] = {""}
    for p in all_files:
        parts = p.split("/")
        for i in range(1, len(parts)):
            dirs_set.add("/".join(parts[:i]))

    changed_paths = changes.paths() if changes is not None else set()
    target_docs: list[str] = []
    for rel in all_files:
        if not _is_context_doc_or_instruction(rel, config.exclude):
            continue
        if full_repo or rel in changed_paths:
            target_docs.append(rel)
    target_docs = sorted(set(target_docs))

    issues: list[RotIssue] = []

    # ROT001: Stale file path reference in docs or instructions
    for rel in target_docs:
        text = _read_repo_text(root, rel, ctx)
        if not text:
            continue
        seen_paths: set[str] = set()
        for line_no, line in _iter_prose_lines(text):
            for m in _BACKTICK_RE.finditer(line):
                cand = _extract_repo_path_candidate(m.group(1))
                if not cand or cand in seen_paths:
                    continue
                if cand in repo_set or cand.rstrip("/") in dirs_set:
                    continue
                # Require an anchored directory prefix already present or explicitly deleted/renamed in changes
                top_dir = cand.split("/", 1)[0]
                in_deleted = cand in changed_paths and any(
                    (c.path == cand and c.is_deleted) or c.old_path == cand
                    for c in (changes.files if changes else [])
                )
                if top_dir in dirs_set or top_dir in _COMMON_REPO_ROOTS or in_deleted:
                    if cand.lower() in _CONVENTIONAL_AGENT_TARGETS and not in_deleted:
                        continue
                    seen_paths.add(cand)
                    rule_def = RULES["ROT001"]
                    issues.append(
                        RotIssue(
                            rule="ROT001",
                            severity=rule_def.severity,
                            file=rel,
                            line=line_no,
                            target=cand,
                            message=f"stale repository path reference '{clean_inline(cand)}' does not exist",
                            fix=rule_def.fix,
                        )
                    )

    # ROT002: Stale symbol or signature arity reference in docs/instructions
    arities = _known_python_arities(root, all_files, ctx)
    removed_syms: set[str] = set()
    if changes is not None:
        defined_now: set[str] = set()
        for cf in all_files:
            if not is_code_path(cf) or is_test_path(cf) or not supports_symbol_extraction(cf):
                continue
            code_txt = _read_repo_text(root, cf, ctx)
            if code_txt:
                defined_now.update(defined_symbols_in_text(cf, code_txt))
        if symbol_map is not None:
            defined_now.update(s.name for s in symbol_map.symbols)
        for ch in changes.files:
            if not supports_symbol_extraction(ch.path):
                continue
            old_names = defined_symbols_in_text(ch.path, "\n".join(line.text for line in ch.removed))
            for sym in old_names:
                if len(sym) >= 4 and not sym.startswith("__") and sym not in defined_now:
                    removed_syms.add(sym)

    doc_scan_for_sym = sorted(
        rel for rel in all_files if _is_context_doc_or_instruction(rel, config.exclude) and (full_repo or removed_syms or rel in changed_paths)
    )
    for rel in doc_scan_for_sym:
        text = _read_repo_text(root, rel, ctx)
        if not text:
            continue
        reported_sym: set[str] = set()
        for line_no, line in _iter_prose_lines(text):
            for sym in sorted(removed_syms):
                if sym in reported_sym:
                    continue
                if f"`{sym}`" in line or re.search(rf"(?<![\w$]){re.escape(sym)}\(", line):
                    reported_sym.add(sym)
                    rule_def = RULES["ROT002"]
                    issues.append(
                        RotIssue(
                            rule="ROT002",
                            severity=rule_def.severity,
                            file=rel,
                            line=line_no,
                            target=sym,
                            message=f"stale symbol reference '{sym}' no longer exists in codebase",
                            fix=rule_def.fix,
                        )
                    )
            for m in _BACKTICK_RE.finditer(line):
                inner = m.group(1)
                cm = _CALL_SIGNATURE_RE.search(inner)
                if not cm:
                    continue
                fn_name, arg_str = cm.group(1), cm.group(2).strip()
                if fn_name not in arities or fn_name in reported_sym:
                    continue
                if not arg_str or "..." in arg_str or "*" in arg_str:
                    continue
                arg_count = len([p for p in arg_str.split(",") if p.strip()])
                min_req, max_arg, def_path = arities[fn_name]
                if arg_count < min_req or arg_count > max_arg:
                    reported_sym.add(fn_name)
                    rule_def = RULES["ROT002"]
                    issues.append(
                        RotIssue(
                            rule="ROT002",
                            severity=rule_def.severity,
                            file=rel,
                            line=line_no,
                            target=fn_name,
                            message=(
                                f"documented call `{fn_name}(...)` supplies {arg_count} arg(s), "
                                f"expected {min_req}..{max_arg} as defined in '{def_path}'"
                            ),
                            fix=rule_def.fix,
                        )
                    )

    # ROT003: Version pin / removed package script drift
    repo_ver = _current_repo_version(root, repo_set, ctx)
    npm_scripts, make_targets = _read_manifest_scripts(root, repo_set, ctx)
    manifest_changed = bool(changed_paths & {"package.json", "Makefile", "pyproject.toml", "ctxproof/__init__.py"})
    docs_for_rot003 = target_docs if not (full_repo or manifest_changed) else sorted(
        rel for rel in all_files if _is_context_doc_or_instruction(rel, config.exclude)
    )
    for rel in docs_for_rot003:
        if rel.lower() in _HISTORICAL_ROT_DOCS:
            continue
        text = _read_repo_text(root, rel, ctx)
        if not text:
            continue
        for line_no, line in _iter_prose_lines(text):
            if repo_ver is not None:
                for vm in _VERSION_PIN_RE.finditer(line):
                    pinned = vm.group(1)
                    if pinned != repo_ver:
                        rule_def = RULES["ROT003"]
                        issues.append(
                            RotIssue(
                                rule="ROT003",
                                severity=rule_def.severity,
                                file=rel,
                                line=line_no,
                                target=pinned,
                                message=f"documented version pin 'ctxproof {pinned}' differs from current version '{repo_ver}'",
                                fix=rule_def.fix,
                            )
                        )
                        break
            for sm in _SCRIPT_CMD_RE.finditer(line):
                full_cmd = sm.group(0).lower()
                script_name = sm.group(1)
                if script_name.startswith("-"):
                    continue
                if full_cmd.startswith(("npm run", "pnpm", "yarn")) and npm_scripts is not None:
                    if script_name not in npm_scripts and script_name not in {"install", "test", "exec"}:
                        rule_def = RULES["ROT003"]
                        issues.append(
                            RotIssue(
                                rule="ROT003",
                                severity=rule_def.severity,
                                file=rel,
                                line=line_no,
                                target=script_name,
                                message=f"documented JS script '{script_name}' missing from package.json",
                                fix=rule_def.fix,
                            )
                        )
                elif full_cmd.startswith("make ") and make_targets is not None and script_name not in make_targets:
                    rule_def = RULES["ROT003"]
                    issues.append(
                        RotIssue(
                            rule="ROT003",
                            severity=rule_def.severity,
                            file=rel,
                            line=line_no,
                            target=script_name,
                            message=f"documented Make target '{script_name}' missing from Makefile",
                            fix=rule_def.fix,
                        )
                    )

    # ROT004: Contradictory tool or workflow directives across instruction/doc files
    ctx_instr_files = sorted(
        rel
        for rel in all_files
        if _is_context_doc_or_instruction(rel, config.exclude)
        and (
            full_repo
            or rel in changed_paths
            or posix(rel).lower() in _DOC_AND_INSTRUCTION_BASENAMES
            or posix(rel).lower().startswith(".cursor/rules/")
        )
    )
    if full_repo or any(r in changed_paths for r in ctx_instr_files):
        test_runners: dict[str, tuple[str, int]] = {}
        pkg_managers: dict[str, tuple[str, int]] = {}
        for rel in ctx_instr_files:
            low_rel = rel.lower()
            if not (
                low_rel in _DOC_AND_INSTRUCTION_BASENAMES
                or low_rel.startswith(".cursor/rules/")
                or low_rel.endswith(("/agents.md", "/claude.md", "/gemini.md"))
            ):
                continue
            text = _read_repo_text(root, rel, ctx)
            if not text:
                continue
            for line_no, line in _iter_prose_lines(text):
                low_line = line.lower()
                if any(tok in low_line for tok in ("always use", "must use", "only use", "never use")):
                    if "pytest" in low_line and "always" in low_line or "must use pytest" in low_line:
                        test_runners.setdefault("pytest", (rel, line_no))
                    elif "unittest" in low_line and ("always" in low_line or "must use unittest" in low_line or "never use pytest" in low_line):
                        test_runners.setdefault("unittest", (rel, line_no))
                    for pm in ("pnpm", "yarn", "npm"):
                        if re.search(rf"\b(?:always|must)\s+use\s+{pm}\b", low_line):
                            pkg_managers.setdefault(pm, (rel, line_no))
        if len(test_runners) > 1:
            names = sorted(test_runners)
            first_file, first_line = test_runners[names[0]]
            rule_def = RULES["ROT004"]
            issues.append(
                RotIssue(
                    rule="ROT004",
                    severity=rule_def.severity,
                    file=first_file,
                    line=first_line,
                    target=", ".join(names),
                    message=f"contradictory test runner directives across instructions: {', '.join(names)}",
                    fix=rule_def.fix,
                )
            )
        if len(pkg_managers) > 1:
            names = sorted(pkg_managers)
            first_file, first_line = pkg_managers[names[0]]
            rule_def = RULES["ROT004"]
            issues.append(
                RotIssue(
                    rule="ROT004",
                    severity=rule_def.severity,
                    file=first_file,
                    line=first_line,
                    target=", ".join(names),
                    message=f"contradictory package manager directives across instructions: {', '.join(names)}",
                    fix=rule_def.fix,
                )
            )

    dedup: dict[tuple[str, str, int | None, str], RotIssue] = {}
    for item in issues:
        dedup[(item.rule, item.file, item.line, item.message)] = item
    sorted_issues = sorted(dedup.values(), key=RotIssue.sort_key)
    checked = sorted(set(target_docs) | set(doc_scan_for_sym))
    return sorted_issues, checked


def check_rot_rule(ctx: Context, rule_id: str) -> list[RotIssue]:
    """Evaluate a single ``ROT*`` rule inside ``scanner.scan`` without redundant full scans."""
    cached = getattr(ctx, "_rot_cache", None)
    if cached is None:
        issues, _ = _collect_rot_issues(
            ctx.root,
            ctx=ctx,
            changes=ctx.changes,
            config=ctx.config,
            full_repo=False,
        )
        cached = issues
        setattr(ctx, "_rot_cache", cached)
    return [issue for issue in cached if issue.rule == rule_id]


def detect_context_rot(
    root: Path,
    changes: ChangeSet | None = None,
    *,
    config: Config | None = None,
    full_repo: bool = False,
    symbol_map: SymbolMap | None = None,
) -> ContextRotReport:
    """Run deterministic context rot analysis on diff changes or the full repository."""
    from .config import Config as ConfigCls

    cfg = config or ConfigCls()
    active_changes = changes if changes is not None else (ChangeSet(files=[], mode="repo", label="repository") if full_repo else collect_changes(root, exclude=cfg.exclude))
    issues, checked = _collect_rot_issues(
        root,
        ctx=None,
        changes=active_changes,
        config=cfg,
        full_repo=full_repo,
        symbol_map=symbol_map,
    )
    counts = {"error": 0, "warning": 0, "info": 0}
    for issue in issues:
        counts[issue.severity] = counts.get(issue.severity, 0) + 1
    scope = "repository" if full_repo else (active_changes.label or active_changes.mode)
    return ContextRotReport(
        root=str(root),
        scope=scope,
        issues=tuple(issues),
        counts=counts,
        files_checked=tuple(checked),
    )


def render_context_rot(rep: ContextRotReport, fmt: str = "text") -> str:
    """Render context rot report in ``text``, ``markdown``, or ``json`` format."""
    if fmt == "json":
        return json.dumps(rep.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "markdown":
        lines = [
            f"# Context Rot Report ({clean_inline(rep.scope)})",
            "",
            f"- Files checked: `{len(rep.files_checked)}`",
            f"- Findings: `{len(rep.issues)}` (`{rep.counts['warning']}` warnings, `{rep.counts['info']}` info)",
            "",
        ]
        if not rep.issues:
            lines.append("No context rot detected.")
        else:
            lines.extend(["| Rule | Severity | Location | Message |", "|---|---|---|---|"])
            for issue in rep.issues:
                loc = f"`{clean_inline(issue.file)}:{issue.line}`" if issue.line else f"`{clean_inline(issue.file)}`"
                msg = clean_inline(issue.message).replace("|", "\\|")
                lines.append(f"| `{issue.rule}` | {issue.severity} | {loc} | {msg} |")
        return "\n".join(lines) + "\n"
    if fmt == "text":
        lines = [
            f"ctxproof context rot · scope={clean_inline(rep.scope)} · checked={len(rep.files_checked)} file(s)",
        ]
        if not rep.issues:
            lines.append("  CLEAN  no context rot detected")
        else:
            for issue in rep.issues:
                loc = f"{clean_inline(issue.file)}:{issue.line}" if issue.line else clean_inline(issue.file)
                lines.append(f"  {issue.severity.upper():<5} {issue.rule}  {loc} — {clean_inline(issue.message)}")
        return "\n".join(lines) + "\n"
    raise ValueError(f"unsupported context rot format '{fmt}' (choose from: text, markdown, json)")
