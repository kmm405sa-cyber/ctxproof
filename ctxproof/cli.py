"""Command-line interface for ctxproof."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__
from .agent import (
    CONTRACT_TEMPLATE,
    ContractError,
    load_contract,
    render_agent,
    verify_contract,
)
from .budgets import ResourceLimitError
from .catalog import RULES, SEVERITY_LABEL, rule_metadata, rules_in_display_order
from .config import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG_TEMPLATE,
    Config,
    ConfigError,
    load_config,
)
from .depgraph import analyze_impact, build_graph, render_impact_text
from .evidence import (
    DEFAULT_EVIDENCE_PATH,
    EvidenceError,
    build_manifest,
    compute_state,
    load_manifest,
    normalize_manifest_path,
    render_evidence_status,
    resolve_manifest_file,
    verify_manifest,
    write_manifest,
)
from .execsec import ExecutionSecurityError, detect_sandbox_backends
from .gitio import (
    GitError,
    collect_changes,
    find_repo_root,
    git_env,
    head_commit,
    list_repo_files,
)
from .languages import LANGUAGES, capability_matrix
from .mcp import run_server
from .model import FAIL_THRESHOLDS, FORMAT_CHOICES, Report
from .policy import (
    PolicyError,
    TrustedPolicy,
    enforce_config_ceiling,
    evaluate_policy,
    load_policy,
)
from .profiles import ProfileError, get_profile, profile_names, resolve_fail_on
from .render import render
from .scanner import scan
from .signing import (
    SigningError,
    crypto_available,
    generate_ed25519_keypair,
    load_detached_signatures,
    load_trust_store,
    sign_manifest_payload,
    write_detached_signature,
)
from .suppressions import DEFAULT_BASELINE_PATH, normalize_baseline_path, write_baseline
from .textsafe import clean_inline

_DOMAIN_ERRORS = (
    GitError,
    ConfigError,
    ProfileError,
    ContractError,
    EvidenceError,
    PolicyError,
    ResourceLimitError,
    ExecutionSecurityError,
    SigningError,
)

_EPILOG = """\
exit codes:
  0  success: no findings at or above the threshold / verdict verified
  1  findings at or above the threshold / claim verdict failed or unverified
  2  usage, git, configuration, contract or evidence error

examples:
  ctxproof check                       verify uncommitted changes
  ctxproof scan --format sarif -o out.sarif
  ctxproof check --staged              verify staged changes before a commit
  ctxproof check --base origin/main    verify a feature branch in CI
  ctxproof check --profile security    run a named rule profile
  ctxproof baseline                    record current findings in a baseline
  ctxproof impact --base origin/main   find dependents, tests and docs affected
  ctxproof graph --format dot          export the import graph
  ctxproof agent verify --contract .ctxproof-contract.toml --run-checks
  ctxproof evidence create --run-checks
  ctxproof evidence verify             check evidence integrity and state binding
  ctxproof mcp                         start the read-only MCP stdio server
  ctxproof doctor --json               environment and capability diagnostics
"""


def _add_source_args(parser: argparse.ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--staged",
        action="store_true",
        help="check the index against HEAD instead of the working tree",
    )
    source.add_argument(
        "--base",
        metavar="REF",
        help="check everything since the merge-base with REF (for branch and CI checks)",
    )
    source.add_argument(
        "--range",
        dest="range_spec",
        metavar="SPEC",
        help="check a commit range passed directly to git diff (e.g. main..HEAD)",
    )


def _add_config_profile_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        metavar="PATH",
        default=None,
        help=f"configuration file to use instead of {CONFIG_FILENAME}",
    )
    parser.add_argument(
        "--profile",
        metavar="PROFILE",
        default=None,
        help=f"rule profile: {', '.join(profile_names())} (overrides config and CTXPROOF_PROFILE)",
    )
    parser.add_argument(
        "--policy",
        metavar="PATH",
        default=None,
        help="external trusted operator policy TOML file (must live outside the inspected repo)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="disable incremental verification cache and analyze every file fresh",
    )


def _add_color_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="ANSI color mode for text output (default: auto)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors (same as --color never)",
    )


def _add_output_arg(parser: argparse.ArgumentParser, help_text: str = "write the output to PATH instead of stdout") -> None:
    parser.add_argument("-o", "--output", metavar="PATH", default=None, help=help_text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctxproof",
        description=(
            "Independent verification for code changes and AI-agent work: "
            "offline, deterministic, read-only, zero dependencies."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-C",
        "--directory",
        metavar="PATH",
        default=None,
        help="run as if ctxproof was started in PATH",
    )

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    check = sub.add_parser(
        "check",
        aliases=["scan"],
        help="verify a change set against the rule catalog",
        description=(
            "Verify changes against the enabled rules. By default the working "
            "tree is compared with HEAD, including untracked files."
        ),
    )
    _add_source_args(check)
    _add_config_profile_args(check)
    check.add_argument(
        "--format",
        dest="format",
        choices=FORMAT_CHOICES,
        default="text",
        help="output format (default: text)",
    )
    check.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=FAIL_THRESHOLDS,
        default=None,
        help="lowest severity that produces exit code 1 (default: error, unless config/profile overrides)",
    )
    check.add_argument(
        "--baseline",
        metavar="PATH",
        default=None,
        help="repository-relative baseline file to suppress known findings (overrides config)",
    )
    check.add_argument(
        "--include-submodules",
        action="store_true",
        help="inspect initialized git submodules recursively (no remote fetches)",
    )
    verbosity = check.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="print summary, risk, and result only in text mode",
    )
    verbosity.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="include finding metadata and coverage counters in text mode",
    )
    _add_color_args(check)
    check.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=None,
        help="write the report to PATH instead of stdout",
    )

    rules = sub.add_parser(
        "rules",
        help="list the rule catalog",
        description="List every rule with its ID, severity, category, confidence and title.",
    )
    rules.add_argument("--json", action="store_true", help="emit the catalog as JSON")

    explain = sub.add_parser(
        "explain",
        help="show details for one rule",
        description="Show severity, category, confidence, summary and remediation for a rule ID.",
    )
    explain.add_argument("rule_id", metavar="RULE_ID", help="rule ID such as SP001")

    init = sub.add_parser(
        "init",
        help=f"create a starter {CONFIG_FILENAME}",
        description=f"Write a starter {CONFIG_FILENAME} in the repository root.",
    )
    init.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing configuration file",
    )

    doctor = sub.add_parser(
        "doctor",
        help="show environment, repository and capability diagnostics",
        description="Report Python, git, repository, configuration and language-capability status.",
    )
    doctor.add_argument("--json", action="store_true", help="emit diagnostics as JSON")
    doctor.add_argument(
        "--config",
        metavar="PATH",
        default=None,
        help=f"configuration file to inspect instead of {CONFIG_FILENAME}",
    )

    baseline = sub.add_parser(
        "baseline",
        help="record current findings in a fingerprint baseline file",
        description=(
            "Run the enabled rules without suppressions and write every current finding "
            "fingerprint to a baseline file. Configure 'baseline' in .ctxproof.toml to use it."
        ),
    )
    _add_source_args(baseline)
    _add_config_profile_args(baseline)
    baseline.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=DEFAULT_BASELINE_PATH,
        help=f"repository-relative baseline path (default: {DEFAULT_BASELINE_PATH})",
    )

    graph = sub.add_parser(
        "graph",
        help="export the deterministic import graph",
        description="Build the import graph for repository code files (Python AST; JS/TS relative imports).",
    )
    graph.add_argument(
        "--format",
        dest="format",
        choices=("json", "dot"),
        default="json",
        help="output format (default: json)",
    )
    graph.add_argument(
        "--config",
        metavar="PATH",
        default=None,
        help=f"configuration file to use instead of {CONFIG_FILENAME}",
    )
    _add_output_arg(graph)

    impact = sub.add_parser(
        "impact",
        help="show dependents, related tests and related docs for a change",
        description=(
            "Combine the import graph, test naming conventions and documentation references "
            "to list what a change can affect."
        ),
    )
    _add_source_args(impact)
    _add_config_profile_args(impact)
    impact.add_argument(
        "--depth",
        type=int,
        default=None,
        metavar="N",
        help="maximum reverse-import depth for transitive dependents (default: unlimited)",
    )
    impact.add_argument(
        "--format",
        dest="format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    _add_output_arg(impact)

    agent = sub.add_parser(
        "agent",
        help="verify agent task contracts and claims",
        description="Deterministic claim verification for agent or author task contracts.",
    )
    agent_sub = agent.add_subparsers(dest="agent_command", metavar="AGENT_COMMAND", required=True)
    agent_verify = agent_sub.add_parser(
        "verify",
        help="verify a contract against the repository and change set",
        description=(
            "Evaluate every claim in a contract. Commands declared by test_passes claims "
            "run only with --run-checks, without a shell and without capturing output."
        ),
    )
    _add_source_args(agent_verify)
    _add_config_profile_args(agent_verify)
    agent_verify.add_argument(
        "--contract",
        metavar="PATH",
        default=".ctxproof-contract.toml",
        help="contract file, relative to the repository root (default: .ctxproof-contract.toml)",
    )
    agent_verify.add_argument(
        "--run-checks",
        action="store_true",
        help="permit execution of commands declared in test_passes claims",
    )
    agent_verify.add_argument(
        "--require-sandbox",
        action="store_true",
        help="require an isolated sandbox backend when executing commands (fail closed otherwise)",
    )
    agent_verify.add_argument(
        "--format",
        dest="format",
        choices=("text", "json", "markdown"),
        default="text",
        help="output format (default: text)",
    )
    _add_color_args(agent_verify)
    _add_output_arg(agent_verify)

    agent_template = agent_sub.add_parser(
        "template",
        help="print a starter contract to stdout",
        description="Print an annotated contract template. Save it, add claims, then run agent verify.",
    )
    _add_output_arg(agent_template, "write the template to PATH instead of stdout")

    evidence = sub.add_parser(
        "evidence",
        help="create and verify state-bound evidence manifests",
        description="Content-addressed verification evidence bound to contract, scan and repository state.",
    )
    evidence_sub = evidence.add_subparsers(
        dest="evidence_command", metavar="EVIDENCE_COMMAND", required=True
    )
    evidence_create = evidence_sub.add_parser(
        "create",
        help="run verification and write an evidence manifest",
        description=(
            "Run the contract and scan, then write a deterministic evidence manifest. "
            "Exit code 0 means the manifest was written; use 'evidence verify' to enforce the verdict."
        ),
    )
    _add_source_args(evidence_create)
    _add_config_profile_args(evidence_create)
    evidence_create.add_argument(
        "--contract",
        metavar="PATH",
        default=".ctxproof-contract.toml",
        help="contract file, relative to the repository root (default: .ctxproof-contract.toml)",
    )
    evidence_create.add_argument(
        "--run-checks",
        action="store_true",
        help="permit execution of commands declared in test_passes claims",
    )
    evidence_create.add_argument(
        "--require-sandbox",
        action="store_true",
        help="require an isolated sandbox backend when executing commands (fail closed otherwise)",
    )
    evidence_create.add_argument(
        "--include-submodules",
        action="store_true",
        help="inspect initialized git submodules recursively in evidence state",
    )
    evidence_create.add_argument(
        "--nonce",
        metavar="VALUE",
        default=None,
        help="externally supplied verification challenge/nonce bound into the manifest",
    )
    evidence_create.add_argument(
        "--timestamp",
        metavar="ISO8601",
        default=None,
        help="caller-supplied UTC timestamp recorded as execution metadata (untrusted clock)",
    )
    evidence_create.add_argument(
        "--sign-key",
        metavar="PATH",
        default=None,
        help="Ed25519 PKCS8 private key PEM file (must live outside the repository)",
    )
    evidence_create.add_argument(
        "--signer",
        metavar="NAME",
        default="ctxproof",
        help="signer identity label attached when signing the manifest",
    )
    evidence_create.add_argument(
        "--detached-sig",
        action="store_true",
        help="write signature to <manifest>.sig.json instead of embedding inside manifest",
    )
    evidence_create.add_argument(
        "--format",
        dest="format",
        choices=("text", "json"),
        default="text",
        help="stdout summary format (default: text); the manifest is always JSON",
    )
    evidence_create.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=DEFAULT_EVIDENCE_PATH,
        help=f"repository-relative manifest path (default: {DEFAULT_EVIDENCE_PATH})",
    )
    evidence_verify = evidence_sub.add_parser(
        "verify",
        help="verify manifest integrity and current state binding",
        description=(
            "Check the manifest self-digest, contract digest and repository state. "
            "Exit 0 only when the manifest is intact, current and its verdict is verified."
        ),
    )
    evidence_verify.add_argument(
        "path",
        nargs="?",
        default=DEFAULT_EVIDENCE_PATH,
        metavar="PATH",
        help=f"repository-relative manifest path (default: {DEFAULT_EVIDENCE_PATH})",
    )
    evidence_verify.add_argument(
        "--contract",
        metavar="PATH",
        default=None,
        help="contract file to compare against the manifest (default: recorded contract path)",
    )
    evidence_verify.add_argument(
        "--policy",
        metavar="PATH",
        default=None,
        help="external trusted operator policy TOML file to enforce on verification",
    )
    evidence_verify.add_argument(
        "--trust-store",
        metavar="PATH",
        default=None,
        help="JSON trust store defining trusted and revoked Ed25519 keys",
    )
    evidence_verify.add_argument(
        "--public-key",
        metavar="PATH",
        default=None,
        help="trusted Ed25519 public key PEM file for direct signature verification",
    )
    evidence_verify.add_argument(
        "--require-signature",
        action="store_true",
        help="require a trusted Ed25519 signature (fails if unsigned or untrusted)",
    )
    evidence_verify.add_argument(
        "--expect-nonce",
        metavar="VALUE",
        default=None,
        help="require manifest challenge_nonce to match VALUE",
    )
    evidence_verify.add_argument(
        "--include-submodules",
        action="store_true",
        help="recursively inspect initialized git submodules when validating state",
    )
    evidence_verify.add_argument(
        "--format",
        dest="format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )

    evidence_keygen = evidence_sub.add_parser(
        "keygen",
        help="generate an Ed25519 signing keypair outside source control",
        description="Generate a PKCS8 Ed25519 private key and SPKI public key using cryptography.",
    )
    evidence_keygen.add_argument("--private", required=True, metavar="PATH", help="output private key PEM path")
    evidence_keygen.add_argument("--public", required=True, metavar="PATH", help="output public key PEM path")
    evidence_keygen.add_argument("--json", action="store_true", help="emit key metadata as JSON")

    evidence_sign = evidence_sub.add_parser(
        "sign",
        help="sign an existing schema 2 evidence manifest with Ed25519",
        description="Attach an embedded or detached Ed25519 signature to an existing manifest.",
    )
    evidence_sign.add_argument(
        "path",
        nargs="?",
        default=DEFAULT_EVIDENCE_PATH,
        metavar="PATH",
        help=f"repository-relative manifest path (default: {DEFAULT_EVIDENCE_PATH})",
    )
    evidence_sign.add_argument("--key", required=True, metavar="PATH", help="Ed25519 private key PEM path")
    evidence_sign.add_argument("--signer", default="ctxproof", metavar="NAME", help="signer label")
    evidence_sign.add_argument("--detached", action="store_true", help="write signature to <manifest>.sig.json")

    policy_cmd = sub.add_parser(
        "policy",
        help="validate and inspect trusted operator policy files",
        description="Evaluate an external trusted policy against repository config.",
    )
    policy_sub = policy_cmd.add_subparsers(dest="policy_command", metavar="POLICY_COMMAND", required=True)
    policy_check = policy_sub.add_parser(
        "check",
        help="validate policy schema and check repository config for weakening",
    )
    policy_check.add_argument("--policy", required=True, metavar="PATH", help="policy TOML path outside repository")
    policy_check.add_argument("--config", default=None, metavar="PATH", help=f"config file instead of {CONFIG_FILENAME}")
    policy_check.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

    mcp = sub.add_parser(
        "mcp",
        help="start the read-only MCP stdio server",
        description=(
            "Serve read-only ctxproof tools over the MCP stdio transport "
            "(newline-delimited JSON-RPC 2.0). No network access, no file writes."
        ),
    )
    mcp.add_argument(
        "--config",
        metavar="PATH",
        default=None,
        help=f"configuration file to use instead of {CONFIG_FILENAME}",
    )
    mcp.add_argument(
        "--policy",
        metavar="PATH",
        default=None,
        help="external trusted operator policy TOML file",
    )
    mcp.add_argument(
        "--trust-store",
        metavar="PATH",
        default=None,
        help="JSON trust store for ctxproof_evidence_status",
    )

    completions = sub.add_parser(
        "completions",
        help="print shell completion script",
        description="Generate a shell completion script for bash, zsh, or powershell.",
    )
    completions.add_argument("shell", choices=("bash", "zsh", "powershell"), help="target shell")

    return parser


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _auto_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


def _resolve_start(directory: str | None) -> Path:
    return Path(directory).expanduser() if directory else Path.cwd()


def _write_stdout(text: str) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()


def _fail(exc: object) -> int:
    print(f"ctxproof: error: {clean_inline(exc)}", file=sys.stderr)
    return 2


def _resolve_color(args: argparse.Namespace) -> bool:
    fmt = getattr(args, "format", "text")
    if getattr(args, "no_color", False) or fmt != "text":
        return False
    if getattr(args, "output", None):
        return False
    if getattr(args, "color", "auto") == "always":
        return True
    if getattr(args, "color", "auto") == "never":
        return False
    return _auto_color()


def _emit(text: str, output: str | None, *, fmt: str, label: str) -> int | None:
    """Write output to stdout or a file. Returns 2 on write failure, else None."""

    if output:
        target = Path(output)
        try:
            target.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            return _fail(f"cannot write {target}: {exc}")
        print(f"ctxproof: wrote {fmt} {label} to {target}", file=sys.stderr)
        return None
    _write_stdout(text)
    return None


def _load_repo_and_config(args: argparse.Namespace) -> tuple[Path, Config]:
    root = find_repo_root(_resolve_start(args.directory))
    config = load_config(root, getattr(args, "config", None))
    profile = getattr(args, "profile", None)
    if profile:
        get_profile(profile)
        config = replace(config, profile=profile)
    return root, config


def _load_optional_policy(args: argparse.Namespace, root: Path | None) -> TrustedPolicy | None:
    raw = getattr(args, "policy", None)
    if not raw:
        return None
    return load_policy(Path(raw).expanduser(), repo_root=root)


def _resolve_contract_path(root: Path, value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = root / path
    try:
        root_resolved = root.resolve()
        resolved = path.resolve()
        resolved.relative_to(root_resolved)
    except (OSError, ValueError) as exc:
        raise ContractError(
            f"contract file must be inside the repository: {value}"
        ) from exc
    if resolved == root_resolved:
        raise ContractError(f"contract path is a directory, not a file: {value}")
    return resolved


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            fail_on=args.fail_on,
            baseline=args.baseline,
            policy=policy,
            include_submodules=bool(getattr(args, "include_submodules", False)),
            use_cache=not bool(getattr(args, "no_cache", False)),
        )
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)

    output = render(
        report,
        args.format,
        color=_resolve_color(args),
        quiet=bool(getattr(args, "quiet", False)),
        verbose=bool(getattr(args, "verbose", False)),
    )
    failure = _emit(output, args.output, fmt=args.format, label="report")
    if failure is not None:
        return failure
    return 1 if report.failed else 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = rules_in_display_order()
    if args.json:
        payload = [rule_metadata(rule) for rule in rules]
        _write_stdout(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0

    rows = [
        (
            rule.id,
            SEVERITY_LABEL[rule.severity],
            rule.category,
            rule.confidence,
            rule.title,
        )
        for rule in rules
    ]
    headers = ("ID", "SEVERITY", "CATEGORY", "CONFIDENCE", "TITLE")
    widths = [
        max(len(headers[column]), max(len(row[column]) for row in rows))
        for column in range(len(headers))
    ]
    lines = []
    for row in (headers, *rows):
        cells = [
            row[column].ljust(widths[column]) if column < len(row) - 1 else row[column]
            for column in range(len(row))
        ]
        lines.append("  ".join(cells).rstrip())
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    rule_id = args.rule_id.strip().upper()
    if rule_id not in RULES:
        print(
            f"ctxproof: error: unknown rule '{clean_inline(args.rule_id)}'. "
            "Run 'ctxproof rules' to list rule IDs.",
            file=sys.stderr,
        )
        return 2
    rule = RULES[rule_id]
    lines = [
        f"{rule.id}  {rule.title}",
        "",
        f"  Severity   {rule.severity}",
        f"  Confidence {rule.confidence}",
        f"  Category   {rule.category} ({rule.category_title})",
        f"  Summary    {rule.summary}",
        f"  Fix        {rule.fix}",
        "",
        f"  Disable    add \"{rule.id}\" to ignore in {CONFIG_FILENAME}",
        f"  Suppress   add a reasoned [[ctxproof.suppress]] entry for \"{rule.id}\"",
    ]
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError as exc:
        return _fail(exc)
    target = root / CONFIG_FILENAME
    if target.exists() and not args.force:
        print(
            f"ctxproof: error: {CONFIG_FILENAME} already exists "
            "(use --force to overwrite)",
            file=sys.stderr,
        )
        return 2
    try:
        target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8", newline="\n")
    except OSError as exc:
        return _fail(f"cannot write {target}: {exc}")
    print(f"created {CONFIG_FILENAME}")
    return 0


def _git_version() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=git_env(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return clean_inline(proc.stdout.strip()) or None


def _cmd_doctor(args: argparse.Namespace) -> int:
    git_version = _git_version()
    repository: dict[str, object] = {"git_work_tree": False, "root": None, "head": None}
    config_block: dict[str, object] = {
        "ok": False,
        "profile": None,
        "fail_on": None,
        "baseline": None,
        "suppressions": 0,
        "expired_suppressions": 0,
        "error": None,
    }
    root: Path | None = None
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError as exc:
        config_block["error"] = clean_inline(exc)
    if root is not None:
        repository = {
            "git_work_tree": True,
            "root": str(root),
            "head": head_commit(root),
        }
        try:
            config = load_config(root, args.config)
        except ConfigError as exc:
            config_block["error"] = clean_inline(exc)
        else:
            try:
                default_fail_on = resolve_fail_on(None, config.fail_on, config.profile)
            except ProfileError as exc:  # pragma: no cover - config validation guards this
                config_block["error"] = clean_inline(exc)
            else:
                config_block.update(
                    {
                        "ok": True,
                        "profile": config.profile,
                        "fail_on": default_fail_on,
                        "baseline": config.baseline,
                        "suppressions": len(config.suppressions),
                        "expired_suppressions": sum(
                            1 for item in config.suppressions if item.is_expired()
                        ),
                    }
                )
    elif args.config:
        config_block["error"] = clean_inline(f"config file {args.config} needs a git repository")

    levels: dict[str, int] = {}
    for support in LANGUAGES:
        levels[support.level] = levels.get(support.level, 0) + 1

    backends = detect_sandbox_backends()
    signing_ok = crypto_available()

    info: dict[str, object] = {
        "tool": "ctxproof",
        "version": __version__,
        "schema": 1,
        "python": platform.python_version(),
        "platform": platform.system(),
        "git": {"available": git_version is not None, "version": git_version},
        "repository": repository,
        "config": config_block,
        "languages": {
            "registered": len(LANGUAGES),
            "extensions": sum(len(item.extensions) for item in LANGUAGES),
            "levels": dict(sorted(levels.items())),
            "capability_matrix": capability_matrix(),
        },
        "security": {
            "signing_available": signing_ok,
            "sandbox_backends": {name: cap.to_dict() for name, cap in backends.items()},
        },
        "network": {"used": False},
    }
    if args.json:
        _write_stdout(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
        return 0

    def line(label: str, value: object) -> str:
        return f"  {label.ljust(14)}{value}"

    isolated_names = [name for name, cap in backends.items() if cap.available and cap.isolated]
    lines = [
        f"ctxproof {__version__} diagnostics",
        "",
        line("Python", info["python"]),
        line("Platform", info["platform"]),
        line("Git", git_version or "not found"),
        line("Repository", repository["root"] or "not a git working tree"),
        line("HEAD", repository["head"] or ("unborn" if repository["git_work_tree"] else "-")),
        line(
            "Config",
            (
                f"ok (profile={config_block['profile']}, fail_on={config_block['fail_on']}, "
                f"suppressions={config_block['suppressions']})"
                if config_block["ok"]
                else f"error: {config_block['error']}"
            ),
        ),
        line("Network", "not used (offline)"),
        line("Signing", "available (PyCA cryptography)" if signing_ok else "unavailable (install optional ctxproof[signing])"),
        line("Sandbox", ", ".join(isolated_names) if isolated_names else "restricted-direct only (no OS isolation backend)"),
        line("Languages", f"{len(LANGUAGES)} registered, {sum(len(item.extensions) for item in LANGUAGES)} extensions"),
    ]
    for support in LANGUAGES:
        if support.level == "ast":
            lines.append(f"    AST: {support.language} ({', '.join(support.extensions)})")
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    try:
        root, config = _load_repo_and_config(args)
        baseline_rel = normalize_baseline_path(args.output)
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            use_suppressions=False,
            extra_excludes=tuple(
                path for path in (baseline_rel, config.baseline) if path
            ),
        )
        _path, payload = write_baseline(root, baseline_rel, report.findings)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    count = len(payload["findings"])  # type: ignore[arg-type]
    _write_stdout(
        f"ctxproof: wrote baseline with {count} finding(s) to {baseline_rel}\n"
    )
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    try:
        root, config = _load_repo_and_config(args)
        files = list_repo_files(root)
        graph = build_graph(root, files, exclude=config.exclude)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    if args.format == "dot":
        output = graph.to_dot()
    else:
        output = json.dumps(graph.to_dict(), indent=2, ensure_ascii=False) + "\n"
    failure = _emit(output, args.output, fmt=args.format, label="graph")
    return failure if failure is not None else 0


def _cmd_impact(args: argparse.Namespace) -> int:
    if args.depth is not None and args.depth < 1:
        return _fail("--depth must be a positive integer")
    try:
        root, config = _load_repo_and_config(args)
        changes = collect_changes(
            root,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            excludes=config.exclude,
        )
        impact = analyze_impact(
            root,
            sorted(changes.paths()),
            list_repo_files(root),
            exclude=config.exclude,
            max_depth=args.depth,
        )
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    if args.format == "json":
        output = json.dumps(impact, indent=2, ensure_ascii=False) + "\n"
    else:
        output = render_impact_text(impact)
    failure = _emit(output, args.output, fmt=args.format, label="impact report")
    return failure if failure is not None else 0


def _cmd_agent_verify(args: argparse.Namespace) -> int:
    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        contract = load_contract(_resolve_contract_path(root, args.contract))
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            policy=policy,
            use_cache=not bool(getattr(args, "no_cache", False)),
        )
        result = verify_contract(
            root,
            contract,
            report,
            run_checks=args.run_checks,
            policy=policy,
            require_sandbox=bool(getattr(args, "require_sandbox", False)),
        )
        pol_eval = evaluate_policy(policy, report=report, verification=result) if (policy and policy.active) else None
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    output = render_agent(result, args.format, color=_resolve_color(args))
    failure = _emit(output, args.output, fmt=args.format, label="verification report")
    if failure is not None:
        return failure
    if pol_eval is not None and not pol_eval.passed:
        return 1
    return 0 if result.verdict == "verified" else 1


def _cmd_agent_template(args: argparse.Namespace) -> int:
    failure = _emit(CONTRACT_TEMPLATE, args.output, fmt="toml", label="contract template")
    return failure if failure is not None else 0


def _cmd_evidence_create(args: argparse.Namespace) -> int:
    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        contract = load_contract(_resolve_contract_path(root, args.contract))
        manifest_rel = normalize_manifest_path(args.output)
        sig_rel = manifest_rel + ".sig.json"
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            extra_excludes=(manifest_rel, sig_rel),
            policy=policy,
            include_submodules=bool(getattr(args, "include_submodules", False)),
            use_cache=not bool(getattr(args, "no_cache", False)),
        )
        state_before = (
            compute_state(
                root,
                report.changes,
                exclude_paths=(manifest_rel, sig_rel),
                include_submodules=bool(getattr(args, "include_submodules", False)),
            )
            if args.run_checks
            else None
        )
        result = verify_contract(
            root,
            contract,
            report,
            run_checks=args.run_checks,
            policy=policy,
            require_sandbox=bool(getattr(args, "require_sandbox", False)),
        )
        if state_before is not None:
            state_after = compute_state(
                root,
                report.changes,
                exclude_paths=(manifest_rel, sig_rel),
                include_submodules=bool(getattr(args, "include_submodules", False)),
            )
            if state_after != state_before:
                raise EvidenceError(
                    "repository state changed while --run-checks commands were running; "
                    "clean up generated files and re-run evidence create"
                )
        manifest = build_manifest(
            root,
            contract,
            report,
            result,
            evidence_path=manifest_rel,
            policy_digest=policy.policy_digest() if (policy and policy.active) else None,
            external_policy_applied=bool(policy and policy.active),
            challenge_nonce=getattr(args, "nonce", None),
            timestamp_utc=getattr(args, "timestamp", None),
            include_submodules=bool(getattr(args, "include_submodules", False)),
        )
        sign_key = getattr(args, "sign_key", None)
        detached_sig = None
        if sign_key:
            sig = sign_manifest_payload(
                manifest,
                Path(sign_key).expanduser(),
                signer=getattr(args, "signer", "ctxproof"),
                repo_root=root,
            )
            if getattr(args, "detached_sig", False):
                detached_sig = sig
            else:
                manifest["signatures"] = [sig]
        path = write_manifest(root, manifest_rel, manifest)
        if detached_sig is not None:
            write_detached_signature(path, detached_sig)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)

    if args.format == "json":
        _write_stdout(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        return 0
    state = manifest["state"]  # type: ignore[index]
    counts = result.counts
    lines = [
        f"ctxproof evidence written to {args.output}",
        "",
        f"  Contract    {contract.id} (sha256 {contract.sha256[:16]})",
        f"  Verdict     {result.verdict} ({counts['verified']} verified, {counts['refuted']} refuted, {counts['unverified']} unverified)",
        f"  HEAD        {str(state['head'])[:12] if state['head'] else 'unborn'}",
        f"  Worktree    {str(state['worktree_digest'])[:16]}",
        f"  Diff        {report.mode} (sha256 {str(state['diff_sha256'])[:16]})",
        f"  Scan        {report.result} \u00b7 score {report.score}/100 ({report.grade})",
        f"  Manifest    {str(manifest['digest'])[:23]}",
        f"  Path        {path}",
        "",
        "Run 'ctxproof evidence verify' to enforce integrity, current state and the verdict.",
    ]
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_evidence_verify(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
        policy = _load_optional_policy(args, root)
        manifest = load_manifest(root, args.path)
        manifest_file = resolve_manifest_file(root, args.path)
        detached = load_detached_signatures(manifest_file) or None
        trust_store_arg = getattr(args, "trust_store", None) or (policy.trust_store if (policy and policy.active) else None)
        trust_store = load_trust_store(Path(trust_store_arg).expanduser()) if trust_store_arg else None
        pub_key_arg = getattr(args, "public_key", None)
        pub_key_pem = Path(pub_key_arg).expanduser().read_bytes() if pub_key_arg else None
        contract_path = (
            _resolve_contract_path(root, args.contract) if args.contract is not None else None
        )
        status = verify_manifest(
            root,
            manifest,
            contract_path=contract_path,
            manifest_path=args.path,
            expected_nonce=getattr(args, "expect_nonce", None),
            expected_policy_digest=policy.policy_digest() if (policy and policy.active) else None,
            trust_store=trust_store,
            public_key_pem=pub_key_pem,
            detached_signatures=detached,
            require_signature=bool(
                getattr(args, "require_signature", False) or (policy and policy.active and policy.require_signature)
            ),
            include_submodules=bool(getattr(args, "include_submodules", False)),
        )
        pol_eval = evaluate_policy(policy, evidence_status=status) if (policy and policy.active) else None
        if pol_eval is not None:
            status["policy"] = pol_eval.to_dict()
    except OSError as exc:
        return _fail(f"cannot read verification input: {exc}")
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    _write_stdout(render_evidence_status(status, args.format))
    if status["status"] != "valid":
        return 2
    if pol_eval is not None and not pol_eval.passed:
        return 1
    return 0 if status["verdict"] == "verified" else 1


def _cmd_evidence_keygen(args: argparse.Namespace) -> int:
    root: Path | None = None
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError:
        root = None
    try:
        info = generate_ed25519_keypair(
            Path(args.private).expanduser(),
            Path(args.public).expanduser(),
            repo_root=root,
        )
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    if args.json:
        _write_stdout(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    else:
        _write_stdout(
            f"ctxproof Ed25519 keypair generated\n"
            f"  Key ID      {info['key_id']}\n"
            f"  Private key {info['private_key']}\n"
            f"  Public key  {info['public_key']}\n"
        )
    return 0


def _cmd_evidence_sign(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
        manifest = load_manifest(root, args.path)
        if manifest.get("schema") != 2:
            raise SigningError("only schema 2 evidence manifests support cryptographic signatures")
        sig = sign_manifest_payload(
            manifest,
            Path(args.key).expanduser(),
            signer=args.signer,
            repo_root=root,
        )
        manifest_file = resolve_manifest_file(root, args.path)
        if args.detached:
            sig_path = write_detached_signature(manifest_file, sig)
            _write_stdout(f"ctxproof: wrote detached signature ({sig['key_id']}) to {sig_path}\n")
        else:
            existing = list(manifest.get("signatures") or [])
            existing.append(sig)
            manifest["signatures"] = existing
            write_manifest(root, args.path, manifest)
            _write_stdout(f"ctxproof: signed manifest ({sig['key_id']}) at {manifest_file}\n")
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    root: Path | None = None
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError:
        root = None
    try:
        policy = load_policy(Path(args.policy).expanduser(), repo_root=root)
        config = load_config(root, args.config)
        _, violations = enforce_config_ceiling(config, policy)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    payload = {
        "policy_id": policy.id,
        "policy_digest": policy.policy_digest(),
        "compliant": not violations,
        "violations": [v.to_dict() for v in violations],
    }
    if args.format == "json":
        _write_stdout(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        _write_stdout(
            f"ctxproof policy {policy.id} ({policy.policy_digest()[:16]})\n"
            f"  Compliant  {'yes' if not violations else 'no'}\n"
            + "".join(f"  - [{v.code}] {v.message}\n" for v in violations)
        )
    return 0 if not violations else 1


def _cmd_completions(args: argparse.Namespace) -> int:
    cmds = "check scan rules explain init doctor baseline graph impact agent evidence policy mcp completions"
    if args.shell == "bash":
        script = (
            "_ctxproof_completions() {\n"
            "  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n"
            f"  if [[ $COMP_CWORD -eq 1 ]]; then COMPREPLY=( $(compgen -W \"{cmds}\" -- \"$cur\") ); fi\n"
            "}\ncomplete -F _ctxproof_completions ctxproof\n"
        )
    elif args.shell == "zsh":
        script = (
            "#compdef ctxproof\n"
            f"_arguments '1:command:({cmds})'\n"
        )
    else:
        script = (
            "Register-ArgumentCompleter -Native -CommandName ctxproof -ScriptBlock {\n"
            "  param($wordToComplete, $commandAst, $cursorPosition)\n"
            f"  '{cmds}'.Split(' ') | Where-Object {{ $_ -like \"$wordToComplete*\" }} | "
            "ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n"
            "}\n"
        )
    _write_stdout(script)
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
        config = load_config(root, args.config)
        policy = _load_optional_policy(args, root)
        trust_store_arg = getattr(args, "trust_store", None) or (policy.trust_store if (policy and policy.active) else None)
        trust_store = load_trust_store(Path(trust_store_arg).expanduser()) if trust_store_arg else None
    except _DOMAIN_ERRORS as exc:
        return _fail(exc)
    return run_server(root, config, policy=policy, trust_store=trust_store)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""

    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command in ("check", "scan"):
            return _cmd_check(args)
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "explain":
            return _cmd_explain(args)
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "baseline":
            return _cmd_baseline(args)
        if args.command == "graph":
            return _cmd_graph(args)
        if args.command == "impact":
            return _cmd_impact(args)
        if args.command == "agent":
            if args.agent_command == "verify":
                return _cmd_agent_verify(args)
            if args.agent_command == "template":
                return _cmd_agent_template(args)
        if args.command == "evidence":
            if args.evidence_command == "create":
                return _cmd_evidence_create(args)
            if args.evidence_command == "verify":
                return _cmd_evidence_verify(args)
            if args.evidence_command == "keygen":
                return _cmd_evidence_keygen(args)
            if args.evidence_command == "sign":
                return _cmd_evidence_sign(args)
        if args.command == "policy":
            if args.policy_command == "check":
                return _cmd_policy_check(args)
        if args.command == "completions":
            return _cmd_completions(args)
        if args.command == "mcp":
            return _cmd_mcp(args)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        return 130
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
