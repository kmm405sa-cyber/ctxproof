"""Command-line interface for ctxproof."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import tomllib
import traceback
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
from .archives import ArchiveSecurityError
from .budgets import DEFAULT_BUDGET, ResourceLimitError
from .cache import VerificationCache, default_cache_dir
from .catalog import RULES, SEVERITY_LABEL, SEVERITY_ORDER, rule_metadata, rules_in_display_order
from .config import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG_TEMPLATE,
    Config,
    ConfigError,
    config_digest,
    load_config,
)
from .context_rot import detect_context_rot, render_context_rot
from .depgraph import analyze_impact, build_graph, render_impact_text
from .diff_format import ALLOWLISTED_FORMATTERS, render_diff_format, run_diff_format
from .doc_repair import DocRepairError, apply_doc_repairs, plan_doc_repairs, render_doc_repair
from .evidence import (
    DEFAULT_EVIDENCE_PATH,
    EvidenceError,
    build_manifest,
    compute_state,
    export_evidence_bundle,
    load_manifest,
    normalize_manifest_path,
    render_evidence_status,
    resolve_manifest_file,
    verify_bundle,
    verify_manifest,
    write_manifest,
)
from .execsec import (
    ExecutionPolicy,
    ExecutionSecurityError,
    detect_sandbox_backends,
    redact_secrets,
    secret_values_from_env,
)
from .gitio import (
    GitError,
    collect_changes,
    find_repo_root,
    git_env,
    head_commit,
    list_repo_files,
)
from .hooks import HookError, evaluate_claude_stop_hook, install_claude_hook, read_claude_hook_stdin
from .instructions import render_instructions_report, validate_instructions
from .lang_parsers import tree_sitter_available, treesitter_status
from .languages import LANGUAGES, capability_matrix
from .mcp import run_server
from .model import FAIL_THRESHOLDS, FORMAT_CHOICES, Report
from .nl_claims import (
    MAX_NL_INPUT_BYTES,
    NLClaimError,
    build_contract_dict_from_text,
    render_nl_result,
    verify_natural_language_claims,
)
from .policy import (
    PolicyError,
    TrustedPolicy,
    enforce_config_ceiling,
    ensure_policy_outside_repo,
    evaluate_policy,
    load_policy,
    parse_policy,
)
from .profiles import ProfileError, get_profile, profile_names, resolve_fail_on, validate_fail_on
from .render import render
from .scanner import scan
from .signing import (
    SigningError,
    crypto_available,
    generate_ed25519_keypair,
    load_detached_policy_signature,
    load_detached_signatures,
    load_trust_store,
    sign_manifest_payload,
    sign_policy_payload,
    verify_policy_signature,
    write_detached_policy_signature,
    write_detached_signature,
)
from .suppressions import DEFAULT_BASELINE_PATH, normalize_baseline_path, write_baseline
from .symbol_map import build_symbol_map, query_symbol_map, render_symbol_map
from .textsafe import clean_inline
from .token_opt import (
    DEFAULT_TOKENIZER,
    TOKENIZER_CHOICES,
    available_tokenizers,
    optimize_context,
    render_optimized_context,
)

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
    ArchiveSecurityError,
    DocRepairError,
    HookError,
    NLClaimError,
)

_EPILOG = """\
exit codes:
  0  success: no findings at or above the threshold / verdict verified
  1  findings at or above the threshold / claim verdict failed or unverified
  2  usage, git, configuration, contract or evidence error

examples:
  ctxproof check                       verify uncommitted changes
  ctxproof scan --format sarif -o out.sarif
  ctxproof check --annotations github  emit GitHub Actions workflow annotations
  ctxproof check --staged              verify staged changes before a commit
  ctxproof check --base origin/main    verify a feature branch in CI
  ctxproof check --profile security    run a named rule profile
  ctxproof baseline                    record current findings in a baseline
  ctxproof impact --base origin/main   find dependents, tests and docs affected
  ctxproof graph --format dot          export the import graph
  ctxproof agent verify --contract .ctxproof-contract.toml --run-checks
  ctxproof agent verify --text "Updated README.md and added parse_cfg"
  ctxproof map --symbol validate --format json
  ctxproof context --budget 3000 --format markdown
  ctxproof rot --repo --format json
  ctxproof instructions check --format text
  ctxproof docs repair --dry-run --format diff
  ctxproof format --check --format diff
  ctxproof hook install-claude --dry-run
  ctxproof evidence create --run-checks
  ctxproof evidence verify             check evidence integrity and state binding
  ctxproof evidence bundle -o .ctxproof/bundle.zip --contract .ctxproof-contract.toml
  ctxproof evidence verify-bundle .ctxproof/bundle.zip --require-signature
  ctxproof policy sign --policy p.toml --key priv.pem
  ctxproof mcp                         start the read-only MCP stdio server
  ctxproof doctor --sandbox            inspect sandbox isolation and tree-sitter status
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


def _add_common_flags(parser: argparse.ArgumentParser, *, is_root: bool = False) -> None:
    default_val = False if is_root else argparse.SUPPRESS
    parser.add_argument(
        "--debug",
        action="store_true",
        default=default_val,
        help="print sanitized traceback details on error",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        default=default_val,
        help="disable interactive behavior and auto-color in CI/scripts",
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
    _add_common_flags(parser, is_root=True)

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
    _add_common_flags(check)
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
    check.add_argument(
        "--annotations",
        choices=("none", "github"),
        default="none",
        help=(
            "emit CI annotations ('github' writes workflow commands to stdout in default text mode, "
            "or stderr when --format is non-text or -o is set; default: none)"
        ),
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
    _add_common_flags(rules)
    rules.add_argument("--json", action="store_true", help="emit the catalog as JSON")

    explain = sub.add_parser(
        "explain",
        help="show details for one rule",
        description="Show severity, category, confidence, summary and remediation for a rule ID.",
    )
    _add_common_flags(explain)
    explain.add_argument("rule_id", metavar="RULE_ID", help="rule ID such as SP001")

    init = sub.add_parser(
        "init",
        help=f"create a starter {CONFIG_FILENAME}",
        description=f"Write a starter {CONFIG_FILENAME} in the repository root.",
    )
    _add_common_flags(init)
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
    _add_common_flags(doctor)
    doctor.add_argument("--json", action="store_true", help="emit diagnostics as JSON")
    doctor.add_argument(
        "--sandbox",
        action="store_true",
        help="focus diagnostics on sandbox isolation backends and optional tree-sitter status",
    )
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
    _add_common_flags(baseline)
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
    _add_common_flags(graph)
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
    _add_common_flags(impact)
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
    _add_common_flags(agent)
    agent_sub = agent.add_subparsers(dest="agent_command", metavar="AGENT_COMMAND", required=True)
    agent_verify = agent_sub.add_parser(
        "verify",
        help="verify a contract against the repository and change set",
        description=(
            "Evaluate every claim in a contract. Commands declared by test_passes claims "
            "run only with --run-checks, without a shell and without capturing output."
        ),
    )
    _add_common_flags(agent_verify)
    _add_source_args(agent_verify)
    _add_config_profile_args(agent_verify)
    agent_verify.add_argument(
        "--contract",
        metavar="PATH",
        default=None,
        help="contract file, relative to the repository root (default: .ctxproof-contract.toml unless --text/--message-file is set)",
    )
    nl_src = agent_verify.add_mutually_exclusive_group()
    nl_src.add_argument(
        "--text",
        metavar="PROSE",
        default=None,
        help="natural-language summary or claim text to extract and verify passively",
    )
    nl_src.add_argument(
        "--message-file",
        metavar="PATH",
        default=None,
        help="file containing natural-language claims to extract and verify",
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
        choices=("text", "json", "markdown", "toml"),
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
    _add_common_flags(agent_template)
    _add_output_arg(agent_template, "write the template to PATH instead of stdout")

    agent_extract = agent_sub.add_parser(
        "extract-contract",
        help="extract structured claims from natural-language text into TOML or JSON",
        description="Deterministically parse prose claims into a draft contract without executing code.",
    )
    _add_common_flags(agent_extract)
    extract_src = agent_extract.add_mutually_exclusive_group(required=True)
    extract_src.add_argument("--text", metavar="PROSE", default=None, help="natural-language text to parse")
    extract_src.add_argument("--message-file", metavar="PATH", default=None, help="file with natural-language text")
    agent_extract.add_argument("--task-id", default="nl-claims", metavar="ID", help="contract task ID (default: nl-claims)")
    agent_extract.add_argument("--title", default="Natural language claims", metavar="TEXT", help="contract task title")
    agent_extract.add_argument("--format", choices=("toml", "json"), default="toml", help="output format (default: toml)")
    _add_output_arg(agent_extract, "write the extracted contract to PATH instead of stdout")

    evidence = sub.add_parser(
        "evidence",
        help="create and verify state-bound evidence manifests",
        description="Content-addressed verification evidence bound to contract, scan and repository state.",
    )
    _add_common_flags(evidence)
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
    _add_common_flags(evidence_create)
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
    _add_common_flags(evidence_verify)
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
    _add_common_flags(evidence_keygen)
    evidence_keygen.add_argument("--private", required=True, metavar="PATH", help="output private key PEM path")
    evidence_keygen.add_argument("--public", required=True, metavar="PATH", help="output public key PEM path")
    evidence_keygen.add_argument("--json", action="store_true", help="emit key metadata as JSON")

    evidence_sign = evidence_sub.add_parser(
        "sign",
        help="sign an existing schema 2 evidence manifest with Ed25519",
        description="Attach an embedded or detached Ed25519 signature to an existing manifest.",
    )
    _add_common_flags(evidence_sign)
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

    evidence_bundle = evidence_sub.add_parser(
        "bundle",
        help="export an evidence manifest and artifacts into a reproducible zip bundle",
        description="Package manifest.json, detached signature, and optional contract/policy files into a deterministic archive.",
    )
    _add_common_flags(evidence_bundle)
    evidence_bundle.add_argument(
        "path",
        nargs="?",
        default=DEFAULT_EVIDENCE_PATH,
        metavar="PATH",
        help=f"repository-relative manifest path (default: {DEFAULT_EVIDENCE_PATH})",
    )
    evidence_bundle.add_argument(
        "-o",
        "--output",
        required=True,
        metavar="PATH",
        help="repository-relative output zip bundle path",
    )
    evidence_bundle.add_argument(
        "--contract",
        metavar="PATH",
        default=None,
        help="optional contract file to embed as contract.toml",
    )
    evidence_bundle.add_argument(
        "--policy",
        metavar="PATH",
        default=None,
        help="optional external policy file to embed as policy.toml",
    )
    evidence_bundle.add_argument(
        "--format",
        dest="format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )

    evidence_verify_bundle = evidence_sub.add_parser(
        "verify-bundle",
        help="verify an exported ctxproof verification zip bundle offline",
        description="Verify archive safety, file checksums, manifest integrity, and optional Ed25519 signature.",
    )
    _add_common_flags(evidence_verify_bundle)
    evidence_verify_bundle.add_argument(
        "bundle",
        metavar="BUNDLE",
        help="path to the exported .zip verification bundle",
    )
    evidence_verify_bundle.add_argument(
        "--trust-store",
        metavar="PATH",
        default=None,
        help="JSON trust store defining trusted and revoked Ed25519 keys",
    )
    evidence_verify_bundle.add_argument(
        "--public-key",
        metavar="PATH",
        default=None,
        help="trusted Ed25519 public key PEM file for direct signature verification",
    )
    evidence_verify_bundle.add_argument(
        "--require-signature",
        action="store_true",
        help="require a trusted Ed25519 signature (fails if unsigned or untrusted)",
    )
    evidence_verify_bundle.add_argument(
        "--format",
        dest="format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )

    policy_cmd = sub.add_parser(
        "policy",
        help="validate, sign, and inspect trusted operator policy files",
        description="Evaluate or sign an external trusted policy against repository config.",
    )
    _add_common_flags(policy_cmd)
    policy_sub = policy_cmd.add_subparsers(dest="policy_command", metavar="POLICY_COMMAND", required=True)
    policy_check = policy_sub.add_parser(
        "check",
        help="validate policy schema, optional signature, and repository config compliance",
    )
    _add_common_flags(policy_check)
    policy_check.add_argument("--policy", required=True, metavar="PATH", help="policy TOML path outside repository")
    policy_check.add_argument("--config", default=None, metavar="PATH", help=f"config file instead of {CONFIG_FILENAME}")
    policy_check.add_argument("--trust-store", default=None, metavar="PATH", help="JSON trust store for Ed25519 policy signature verification")
    policy_check.add_argument("--public-key", default=None, metavar="PATH", help="trusted Ed25519 public key PEM for policy signature verification")
    policy_check.add_argument("--require-signature", action="store_true", help="require a valid trusted Ed25519 detached signature on the policy")
    policy_check.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

    policy_sign = policy_sub.add_parser(
        "sign",
        help="sign an external trusted policy TOML with Ed25519",
        description="Create a detached <policy>.sig.json Ed25519 signature beside an external policy file.",
    )
    _add_common_flags(policy_sign)
    policy_sign.add_argument("--policy", required=True, metavar="PATH", help="policy TOML path outside repository")
    policy_sign.add_argument("--key", required=True, metavar="PATH", help="Ed25519 PKCS8 private key PEM path outside repository")
    policy_sign.add_argument("--signer", default="ctxproof", metavar="NAME", help="signer identity label")
    policy_sign.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

    mcp = sub.add_parser(
        "mcp",
        help="start the read-only MCP stdio server",
        description=(
            "Serve read-only ctxproof tools over the MCP stdio transport "
            "(newline-delimited JSON-RPC 2.0). No network access, no file writes."
        ),
    )
    _add_common_flags(mcp)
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
    _add_common_flags(completions)
    completions.add_argument("shell", choices=("bash", "zsh", "powershell"), help="target shell")

    sym_map = sub.add_parser(
        "map",
        help="build and query the repository symbol map",
        description="Index repository definitions, signatures, imports, and reverse dependents across languages.",
    )
    _add_common_flags(sym_map)
    sym_map.add_argument("--symbol", metavar="QUERY", default=None, help="filter by symbol name, substring, or glob")
    sym_map.add_argument("--path", metavar="QUERY", default=None, help="filter by repository path, prefix, or glob")
    sym_map.add_argument("--limit", type=int, default=None, metavar="N", help="maximum symbol entries to emit")
    sym_map.add_argument("--budget", type=int, default=None, metavar="TOKENS", help="token cap on returned entries")
    sym_map.add_argument("--config", metavar="PATH", default=None, help=f"configuration file instead of {CONFIG_FILENAME}")
    sym_map.add_argument("--no-cache", action="store_true", help="disable incremental symbol-map cache")
    sym_map.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="output format (default: text)")
    _add_output_arg(sym_map)

    ctx_opt = sub.add_parser(
        "context",
        aliases=["pack"],
        help="optimize and pack verification context under a token budget",
        description="Rank and pack findings, diff hunks, affected symbol signatures, and impact metadata within a token budget.",
    )
    _add_common_flags(ctx_opt)
    _add_source_args(ctx_opt)
    _add_config_profile_args(ctx_opt)
    ctx_opt.add_argument("--budget", type=int, default=4000, metavar="TOKENS", help="deterministic token budget (default: 4000)")
    ctx_opt.add_argument(
        "--tokenizer",
        choices=TOKENIZER_CHOICES,
        default=DEFAULT_TOKENIZER,
        help="token counter/estimator: chars-per-4 (default heuristic), code-aware, auto, or optional tiktoken encoding (o200k_base, cl100k_base, p50k_base)",
    )
    ctx_opt.add_argument("--contract", metavar="PATH", default=None, help="optional repository-relative contract to include")
    ctx_opt.add_argument("--include-bodies", action="store_true", help="include unchanged symbol bodies when budget permits")
    ctx_opt.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="output format (default: text)")
    _add_output_arg(ctx_opt)

    rot_cmd = sub.add_parser(
        "rot",
        help="detect stale docs, removed symbols, and contradictory instructions",
        description="Scan changed or full repository documentation and instructions for context rot (ROT001-ROT004).",
    )
    _add_common_flags(rot_cmd)
    _add_source_args(rot_cmd)
    _add_config_profile_args(rot_cmd)
    rot_cmd.add_argument("--repo", action="store_true", help="check all non-historical docs and instructions in repository")
    rot_cmd.add_argument("--fail-on", choices=FAIL_THRESHOLDS, default=None, help="lowest severity causing exit code 1")
    rot_cmd.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="output format (default: text)")
    _add_output_arg(rot_cmd)

    instr_cmd = sub.add_parser(
        "instructions",
        help="validate AI agent instruction files (CLAUDE.md, AGENTS.md, rules)",
        description="Audit instruction files for hardcoded secrets, dangerous bypasses, dead paths/flags, conflicts, and token bloat.",
    )
    _add_common_flags(instr_cmd)
    instr_cmd.add_argument("action", nargs="?", choices=("check",), default="check", help="validation action (default: check)")
    instr_cmd.add_argument("--config", metavar="PATH", default=None, help=f"configuration file instead of {CONFIG_FILENAME}")
    instr_cmd.add_argument("--fail-on", choices=FAIL_THRESHOLDS, default="error", help="lowest severity causing exit code 1 (default: error)")
    instr_cmd.add_argument("--max-tokens-warning", type=int, default=3000, metavar="TOKENS", help="per-file token warning threshold (default: 3000)")
    instr_cmd.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="output format (default: text)")
    _add_output_arg(instr_cmd)

    docs_cmd = sub.add_parser(
        "docs",
        help="documentation consistency and safe repair utilities",
        description="Inspect or safely repair deterministic broken Markdown links and symbol renames.",
    )
    _add_common_flags(docs_cmd)
    docs_sub = docs_cmd.add_subparsers(dest="docs_command", metavar="DOCS_COMMAND", required=True)
    docs_repair = docs_sub.add_parser(
        "repair",
        help="preview or apply deterministic Markdown link and symbol rename repairs",
        description="Defaults to read-only --dry-run preview; pass --apply to modify contained documentation files.",
    )
    _add_common_flags(docs_repair)
    _add_source_args(docs_repair)
    _add_config_profile_args(docs_repair)
    docs_mode = docs_repair.add_mutually_exclusive_group()
    docs_mode.add_argument("--dry-run", action="store_true", help="preview patch without writing files (default)")
    docs_mode.add_argument("--apply", action="store_true", help="write deterministic high-confidence repairs inside repository")
    docs_repair.add_argument("--format", choices=("text", "diff", "json", "markdown"), default="text", help="output format (default: text)")
    _add_output_arg(docs_repair)

    fmt_cmd = sub.add_parser(
        "format",
        help="check or apply formatting strictly scoped to changed diff lines",
        description="Check or normalize whitespace/newlines on changed diff hunks (read-only --check by default).",
    )
    _add_common_flags(fmt_cmd)
    _add_source_args(fmt_cmd)
    _add_config_profile_args(fmt_cmd)
    fmt_mode = fmt_cmd.add_mutually_exclusive_group()
    fmt_mode.add_argument("--check", action="store_true", help="check changed lines without modifying files (default)")
    fmt_mode.add_argument("--dry-run", action="store_true", help="alias for --check")
    fmt_mode.add_argument("--apply", action="store_true", help="apply diff-scoped formatting changes to repository files")
    fmt_cmd.add_argument("--tool", choices=ALLOWLISTED_FORMATTERS, default="builtin", help="formatter engine (default: builtin)")
    fmt_cmd.add_argument("--allow-tools", action="store_true", help="explicitly permit invoking an external allowlisted formatter")
    fmt_cmd.add_argument("--require-sandbox", action="store_true", help="require isolated sandbox when invoking external formatter")
    fmt_cmd.add_argument("--format", choices=("text", "diff", "json", "markdown"), default="text", help="output format (default: text)")
    _add_output_arg(fmt_cmd)

    hook_cmd = sub.add_parser(
        "hook",
        help="coding agent lifecycle hooks (Claude Code Stop hook)",
        description="Run or install loop-safe verification hooks for coding agents.",
    )
    _add_common_flags(hook_cmd)
    hook_sub = hook_cmd.add_subparsers(dest="hook_command", metavar="HOOK_COMMAND", required=True)
    hook_stop = hook_sub.add_parser(
        "claude-stop",
        help="evaluate Claude Code Stop hook JSON payload from stdin or --stdin-file",
    )
    _add_common_flags(hook_stop)
    hook_stop.add_argument("--contract", metavar="PATH", default=None, help="optional repository-relative contract to verify passively")
    hook_stop.add_argument("--policy", metavar="PATH", default=None, help="external trusted policy TOML file")
    hook_stop.add_argument("--config", metavar="PATH", default=None, help=f"configuration file instead of {CONFIG_FILENAME}")
    hook_stop.add_argument("--verify-message", action="store_true", help="extract and verify claims from last_assistant_message")
    hook_stop.add_argument("--check-rot", action="store_true", help="include context rot check during Stop hook evaluation")
    hook_stop.add_argument("--fail-on", choices=FAIL_THRESHOLDS, default="error", help="threshold that triggers block decision (default: error)")
    hook_stop.add_argument("--max-blocks", type=int, default=2, metavar="N", help="maximum consecutive blocks when stop_hook_active is true (default: 2)")
    hook_stop.add_argument("--stdin-file", metavar="PATH", default=None, help="read hook JSON payload from file instead of stdin")
    hook_stop.add_argument("--format", choices=("json", "text"), default="json", help="output format (default: json for Claude Code protocol)")

    hook_install = hook_sub.add_parser(
        "install-claude",
        help="preview or write Claude Code Stop hook settings snippet",
    )
    _add_common_flags(hook_install)
    hook_mode = hook_install.add_mutually_exclusive_group()
    hook_mode.add_argument("--dry-run", action="store_true", help="preview merged JSON settings without writing (default)")
    hook_mode.add_argument("--apply", action="store_true", help="write merged hook settings inside repository")
    hook_install.add_argument("--target", metavar="PATH", default=".claude/settings.local.json", help="repository-relative target settings file")
    hook_install.add_argument("--command", dest="hook_exec_command", metavar="CMD", default="ctxproof hook claude-stop --verify-message", help="hook command string")
    hook_install.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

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


def _is_debug(args: argparse.Namespace | None) -> bool:
    return bool(getattr(args, "debug", False)) if args is not None else False


def _fail(exc: object, *, debug: bool = False) -> int:
    secrets = secret_values_from_env()
    safe_msg = redact_secrets(clean_inline(exc), extra_secrets=secrets)
    print(f"ctxproof: error: {safe_msg}", file=sys.stderr)
    if debug:
        err_obj = exc if isinstance(exc, BaseException) else sys.exc_info()[1]
        if err_obj is not None and err_obj.__traceback__ is not None:
            raw_tb = "".join(
                traceback.format_exception(type(err_obj), err_obj, err_obj.__traceback__)
            )
            sanitized_lines = [
                redact_secrets(clean_inline(line), extra_secrets=secrets)
                for line in raw_tb.splitlines()
            ]
            tb_text = "\n".join(line for line in sanitized_lines if line)
            if tb_text:
                print(tb_text, file=sys.stderr)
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
    if getattr(args, "non_interactive", False):
        return False
    return _auto_color()


def _emit(
    text: str,
    output: str | None,
    *,
    fmt: str,
    label: str,
    debug: bool = False,
) -> int | None:
    """Write output to stdout or a file. Returns 2 on write failure, else None."""

    if output:
        target = Path(output)
        try:
            target.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            return _fail(f"cannot write {target}: {exc}", debug=debug)
        print(f"ctxproof: wrote {fmt} {label} to {target}", file=sys.stderr)
        return None
    _write_stdout(text)
    return None


def _escape_gh_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(value: str) -> str:
    return (
        _escape_gh_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _render_github_annotations(report: Report) -> str:
    from . import render as render_mod

    custom_renderer = getattr(render_mod, "render_github_annotations", None)
    if callable(custom_renderer):
        return str(custom_renderer(report))

    level_map = {"error": "error", "warning": "warning", "info": "notice"}
    lines: list[str] = []
    for finding in report.findings:
        level = level_map.get(finding.severity, "notice")
        title = _escape_gh_prop(clean_inline(f"{finding.rule} {finding.title}"))
        props: list[str] = []
        if finding.file:
            props.append(f"file={_escape_gh_prop(clean_inline(finding.file))}")
            if finding.line is not None and finding.line >= 1:
                props.append(f"line={finding.line}")
        props.append(f"title={title}")
        msg = _escape_gh_data(clean_inline(f"{finding.message} (fix: {finding.fix})"))
        lines.append(f"::{level} {','.join(props)}::{msg}")
    return ("\n".join(lines) + "\n") if lines else ""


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
    debug = _is_debug(args)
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
        return _fail(exc, debug=debug)

    output = render(
        report,
        args.format,
        color=_resolve_color(args),
        quiet=bool(getattr(args, "quiet", False)),
        verbose=bool(getattr(args, "verbose", False)),
    )
    failure = _emit(output, args.output, fmt=args.format, label="report", debug=debug)
    if failure is not None:
        return failure
    if getattr(args, "annotations", "none") == "github":
        annotations = _render_github_annotations(report)
        if annotations:
            if args.format == "text" and not args.output:
                _write_stdout(annotations)
            else:
                sys.stderr.write(annotations)
                sys.stderr.flush()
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
        return _fail(
            f"unknown rule '{args.rule_id}'. Run 'ctxproof rules' to list rule IDs.",
            debug=_is_debug(args),
        )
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
    debug = _is_debug(args)
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError as exc:
        return _fail(exc, debug=debug)
    target = root / CONFIG_FILENAME
    if target.exists() and not args.force:
        return _fail(
            f"{CONFIG_FILENAME} already exists (use --force to overwrite)",
            debug=debug,
        )
    try:
        target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8", newline="\n")
    except OSError as exc:
        return _fail(f"cannot write {target}: {exc}", debug=debug)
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
    ts_status = treesitter_status()
    tree_sitter_ok = bool(ts_status.get("runtime_available", False)) or tree_sitter_available()
    isolated_names = [name for name, cap in backends.items() if cap.available and cap.isolated]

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
            "tree_sitter_available": tree_sitter_ok,
            "treesitter_status": ts_status,
            "capability_matrix": capability_matrix(),
        },
        "security": {
            "signing_available": signing_ok,
            "isolated_available": bool(isolated_names),
            "isolated_backends": isolated_names,
            "sandbox_backends": {name: cap.to_dict() for name, cap in backends.items()},
        },
        "tokenizers": available_tokenizers(),
        "network": {"used": False},
    }
    if args.json:
        _write_stdout(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
        return 0

    def line(label: str, value: object) -> str:
        return f"  {label.ljust(14)}{value}"

    if getattr(args, "sandbox", False):
        lines = [
            f"ctxproof {__version__} sandbox diagnostics",
            "",
            line("Python", info["python"]),
            line("Platform", info["platform"]),
            line(
                "Isolated",
                ", ".join(isolated_names)
                if isolated_names
                else "none (restricted-direct only; --require-sandbox fails closed)",
            ),
            line(
                "Tree-sitter",
                "available"
                if tree_sitter_ok
                else "unavailable (optional; stdlib AST + lexical parsers active)",
            ),
            line(
                "Signing",
                "available (PyCA cryptography)"
                if signing_ok
                else "unavailable (install optional ctxproof[signing])",
            ),
            "",
            "  Sandbox backends:",
        ]
        for name, cap in backends.items():
            status_lbl = "available" if cap.available else "unavailable"
            net_lbl = "network-restricted" if cap.network_restricted else "network-unrestricted"
            lines.append(
                f"    {name.ljust(20)}{status_lbl.ljust(13)}"
                f"level={cap.isolation_level}  {net_lbl}  {clean_inline(cap.notes)}"
            )
        _write_stdout("\n".join(lines) + "\n")
        return 0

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
        line("Tree-sitter", "available" if tree_sitter_ok else "unavailable (optional; stdlib AST + lexical parsers active)"),
        line("Languages", f"{len(LANGUAGES)} registered, {sum(len(item.extensions) for item in LANGUAGES)} extensions"),
    ]
    for support in LANGUAGES:
        if support.level == "ast":
            lines.append(f"    AST: {support.language} ({', '.join(support.extensions)})")
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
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
        return _fail(exc, debug=debug)
    count = len(payload["findings"])  # type: ignore[arg-type]
    _write_stdout(
        f"ctxproof: wrote baseline with {count} finding(s) to {baseline_rel}\n"
    )
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        files = list_repo_files(root)
        graph = build_graph(root, files, exclude=config.exclude)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)
    if args.format == "dot":
        output = graph.to_dot()
    else:
        output = json.dumps(graph.to_dict(), indent=2, ensure_ascii=False) + "\n"
    failure = _emit(output, args.output, fmt=args.format, label="graph", debug=debug)
    return failure if failure is not None else 0


def _cmd_impact(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    if args.depth is not None and args.depth < 1:
        return _fail("--depth must be a positive integer", debug=debug)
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
        return _fail(exc, debug=debug)
    if args.format == "json":
        output = json.dumps(impact, indent=2, ensure_ascii=False) + "\n"
    else:
        output = render_impact_text(impact)
    failure = _emit(output, args.output, fmt=args.format, label="impact report", debug=debug)
    return failure if failure is not None else 0


def _read_nl_text_input(text_arg: str | None, file_arg: str | None) -> str:
    if text_arg is not None:
        return text_arg
    if file_arg is not None:
        path = Path(file_arg).expanduser()
        if not path.is_file():
            raise NLClaimError(f"message file not found: {path}")
        if path.stat().st_size > MAX_NL_INPUT_BYTES:
            raise NLClaimError(f"message file exceeds {MAX_NL_INPUT_BYTES} byte limit")
        return path.read_text(encoding="utf-8", errors="replace")
    raise NLClaimError("provide --text or --message-file")


def _cmd_agent_verify(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    nl_text_arg = getattr(args, "text", None)
    nl_file_arg = getattr(args, "message_file", None)
    if nl_text_arg is not None or nl_file_arg is not None:
        if getattr(args, "contract", None) is not None:
            return _fail("--contract cannot be combined with --text or --message-file", debug=debug)
        try:
            root, config = _load_repo_and_config(args)
            policy = _load_optional_policy(args, root)
            raw_text = _read_nl_text_input(nl_text_arg, nl_file_arg)
            exec_pol = ExecutionPolicy(
                allow_execution=bool(args.run_checks),
                require_sandbox=bool(getattr(args, "require_sandbox", False)),
            )
            nl_res = verify_natural_language_claims(
                root,
                raw_text,
                config=config,
                staged=args.staged,
                base=args.base,
                run_checks=bool(args.run_checks),
                execution_policy=exec_pol,
                policy=policy,
            )
        except OSError as exc:
            return _fail(f"cannot read message input: {exc}", debug=debug)
        except (ValueError, *_DOMAIN_ERRORS) as exc:
            return _fail(exc, debug=debug)
        output = render_nl_result(nl_res, args.format)
        failure = _emit(output, args.output, fmt=args.format, label="nl verification report", debug=debug)
        if failure is not None:
            return failure
        return 0 if nl_res.verdict == "verified" else 1

    if args.format == "toml":
        return _fail("--format toml requires --text or --message-file (or use 'agent extract-contract')", debug=debug)

    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        contract_arg = args.contract or ".ctxproof-contract.toml"
        contract = load_contract(_resolve_contract_path(root, contract_arg))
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
        return _fail(exc, debug=debug)
    output = render_agent(result, args.format, color=_resolve_color(args))
    failure = _emit(output, args.output, fmt=args.format, label="verification report", debug=debug)
    if failure is not None:
        return failure
    if pol_eval is not None and not pol_eval.passed:
        return 1
    return 0 if result.verdict == "verified" else 1


def _cmd_agent_template(args: argparse.Namespace) -> int:
    failure = _emit(CONTRACT_TEMPLATE, args.output, fmt="toml", label="contract template", debug=_is_debug(args))
    return failure if failure is not None else 0


def _cmd_agent_extract_contract(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        raw_text = _read_nl_text_input(args.text, args.message_file)
        contract_dict, extracted = build_contract_dict_from_text(
            raw_text, task_id=args.task_id, title=args.title
        )
        if args.format == "json":
            output = (
                json.dumps(
                    {
                        "contract": contract_dict,
                        "extracted": [item.to_dict() for item in extracted],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            )
        else:
            from .nl_claims import _contract_dict_to_toml

            output = _contract_dict_to_toml(contract_dict, extracted)
    except OSError as exc:
        return _fail(f"cannot read message input: {exc}", debug=debug)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="extracted contract", debug=debug)
    return failure if failure is not None else 0


def _cmd_evidence_create(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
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
        return _fail(exc, debug=debug)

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
    debug = _is_debug(args)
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
        return _fail(f"cannot read verification input: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)
    _write_stdout(render_evidence_status(status, args.format))
    if status["status"] != "valid":
        return 2
    if pol_eval is not None and not pol_eval.passed:
        return 1
    return 0 if status["verdict"] == "verified" else 1


def _cmd_evidence_keygen(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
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
        return _fail(exc, debug=debug)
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
    debug = _is_debug(args)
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
        return _fail(exc, debug=debug)
    return 0


def _cmd_evidence_bundle(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root = find_repo_root(_resolve_start(args.directory))
        policy = _load_optional_policy(args, root)
        contract_path: Path | None = None
        if args.contract is not None:
            contract_path = _resolve_contract_path(root, args.contract)
            if not contract_path.is_file():
                raise ContractError(f"contract file not found: {args.contract}")
        bundle_rel = args.output
        out_candidate = Path(bundle_rel).expanduser()
        if out_candidate.is_absolute():
            try:
                bundle_rel = out_candidate.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                pass
        info = export_evidence_bundle(
            root,
            args.path,
            bundle_rel,
            contract_path=contract_path,
            policy_path=policy.source_path if (policy and policy.active) else None,
        )
    except OSError as exc:
        return _fail(f"cannot export evidence bundle: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)

    if getattr(args, "format", "text") == "json":
        _write_stdout(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    else:
        files = ", ".join(str(item) for item in info.get("files", []))  # type: ignore[union-attr]
        lines = [
            f"ctxproof evidence bundle written to {bundle_rel}",
            "",
            f"  Bundle SHA256 {str(info.get('bundle_sha256') or '')[:16]}",
            f"  Files         {files}",
            f"  Path          {info.get('bundle_path')}",
        ]
        _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_evidence_verify_bundle(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        start = _resolve_start(args.directory)
        raw_bundle = Path(args.bundle).expanduser()
        bundle_path = raw_bundle if raw_bundle.is_absolute() else (start / raw_bundle)
        trust_store_arg = getattr(args, "trust_store", None)
        trust_store = (
            load_trust_store(Path(trust_store_arg).expanduser())
            if trust_store_arg
            else None
        )
        pub_key_arg = getattr(args, "public_key", None)
        pub_key_pem = (
            Path(pub_key_arg).expanduser().read_bytes()
            if pub_key_arg
            else None
        )
        status = verify_bundle(
            bundle_path,
            trust_store=trust_store,  # type: ignore[arg-type]
            public_key_pem=pub_key_pem,
            require_signature=bool(getattr(args, "require_signature", False)),
        )
    except OSError as exc:
        return _fail(f"cannot read bundle verification input: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)

    if args.format == "json":
        _write_stdout(json.dumps(status, indent=2, ensure_ascii=False) + "\n")
    else:
        signers = status.get("signers") or []
        lines = [
            "ctxproof bundle verification",
            "",
            f"  Valid       {'yes' if status.get('valid') else 'no'}",
            f"  Format      {status.get('format')}",
            f"  Verdict     {status.get('verdict')}",
            f"  Checksums   {'ok' if status.get('checksums_ok') else 'failed'}",
            f"  Integrity   {'ok' if status.get('manifest_integrity_ok') else 'failed'}",
            f"  Auth        {status.get('authenticity', 'unsigned')}",
            f"  SHA256      {str(status.get('bundle_sha256') or '')[:16]}",
        ]
        if signers:
            lines.append(
                f"  Signers     {', '.join(clean_inline(s) for s in signers)}"  # type: ignore[union-attr]
            )
        reasons = status.get("reasons") or []
        if reasons:
            lines.append("")
            for reason in reasons:  # type: ignore[union-attr]
                lines.append(f"  - {clean_inline(reason)}")
        _write_stdout("\n".join(lines) + "\n")

    if not status.get("valid"):
        return 2
    return 0 if status.get("verdict") == "verified" else 1


def _cmd_policy_check(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    root: Path | None = None
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError:
        root = None
    try:
        policy_path = Path(args.policy).expanduser()
        trust_store_arg = getattr(args, "trust_store", None)
        trust_store = (
            load_trust_store(Path(trust_store_arg).expanduser())
            if trust_store_arg
            else None
        )
        pub_key_arg = getattr(args, "public_key", None)
        pub_key_pem = (
            Path(pub_key_arg).expanduser().read_bytes()
            if pub_key_arg
            else None
        )
        require_sig = bool(getattr(args, "require_signature", False))
        policy = load_policy(
            policy_path,
            repo_root=root,
            require_signature=require_sig,
            trust_store=trust_store,
            public_key_pem=pub_key_pem,
        )
        sig_verified = policy.signature_verified
        if sig_verified is None and (trust_store is not None or pub_key_pem is not None):
            sig_env = load_detached_policy_signature(policy_path)
            if sig_env is not None:
                sig_status = verify_policy_signature(
                    policy_path.read_bytes(),
                    sig_env,
                    trust_store=trust_store,
                    public_key_pem=pub_key_pem,
                )
                auth = sig_status.get("authenticity")
                if auth in {"invalid_signature", "revoked_signer"}:
                    reasons = "; ".join(str(r) for r in sig_status.get("reasons", []))
                    raise PolicyError(
                        f"policy signature verification failed for {policy_path} ({auth}: {reasons})"
                    )
                sig_verified = auth == "valid_trusted"
        config = load_config(root, args.config)
        _, violations = enforce_config_ceiling(config, policy)
    except OSError as exc:
        return _fail(f"cannot read policy verification input: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)
    payload = {
        "policy_id": policy.id,
        "policy_digest": policy.policy_digest(),
        "signature_verified": sig_verified,
        "compliant": not violations,
        "violations": [v.to_dict() for v in violations],
    }
    if args.format == "json":
        _write_stdout(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        sig_line = ""
        if sig_verified is True:
            sig_line = "  Signature  verified\n"
        elif sig_verified is False:
            sig_line = "  Signature  untrusted\n"
        _write_stdout(
            f"ctxproof policy {policy.id} ({policy.policy_digest()[:16]})\n"
            f"{sig_line}"
            f"  Compliant  {'yes' if not violations else 'no'}\n"
            + "".join(f"  - [{v.code}] {v.message}\n" for v in violations)
        )
    return 0 if not violations else 1


def _cmd_policy_sign(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    root: Path | None = None
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError:
        root = None
    try:
        policy_path = Path(args.policy).expanduser()
        if not policy_path.is_file():
            raise PolicyError(f"policy file not found: {policy_path}")
        ensure_policy_outside_repo(policy_path, root)
        if policy_path.stat().st_size > DEFAULT_BUDGET.max_config_bytes:
            raise PolicyError(
                f"policy file exceeds {DEFAULT_BUDGET.max_config_bytes} byte limit"
            )
        raw = policy_path.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
        parse_policy(data, source=str(policy_path), path=policy_path)
        envelope = sign_policy_payload(
            raw,
            Path(args.key).expanduser(),
            signer=args.signer,
            repo_root=root,
        )
        sig_path = write_detached_policy_signature(policy_path, envelope)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return _fail(f"cannot sign policy {args.policy}: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)

    if getattr(args, "format", "text") == "json":
        _write_stdout(
            json.dumps(
                {
                    "policy": str(policy_path),
                    "signature_file": str(sig_path),
                    "key_id": envelope["key_id"],
                    "key_fingerprint": envelope["key_fingerprint"],
                    "signer": envelope["signer"],
                    "policy_sha256": envelope["policy_sha256"],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    else:
        _write_stdout(
            f"ctxproof: wrote detached policy signature ({envelope['key_id']}) to {sig_path}\n"
        )
    return 0


def _cmd_completions(args: argparse.Namespace) -> int:
    cmds = "check scan rules explain init doctor baseline graph impact map context pack rot instructions docs format hook agent evidence policy mcp completions"
    common_flags = "--debug --non-interactive --help"
    agent_cmds = "verify template extract-contract"
    evidence_cmds = "create verify keygen sign bundle verify-bundle"
    policy_cmds = "check sign"
    shell_cmds = "bash zsh powershell"
    if args.shell == "bash":
        script = (
            "_ctxproof_completions() {\n"
            "  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n"
            "  local cmd=\"${COMP_WORDS[1]:-}\"\n"
            "  if [[ $COMP_CWORD -eq 1 ]]; then\n"
            f"    COMPREPLY=( $(compgen -W \"{cmds} --version --directory {common_flags}\" -- \"$cur\") )\n"
            "    return\n"
            "  fi\n"
            "  if [[ $COMP_CWORD -eq 2 ]]; then\n"
            "    case \"$cmd\" in\n"
            f"      agent) COMPREPLY=( $(compgen -W \"{agent_cmds} {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      evidence) COMPREPLY=( $(compgen -W \"{evidence_cmds} {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      policy) COMPREPLY=( $(compgen -W \"{policy_cmds} {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      completions) COMPREPLY=( $(compgen -W \"{shell_cmds} {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      check|scan) COMPREPLY=( $(compgen -W \"--staged --base --range --config --profile --policy --no-cache --format --fail-on --baseline --include-submodules --annotations --quiet --verbose --color --no-color --output {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      doctor) COMPREPLY=( $(compgen -W \"--json --sandbox --config {common_flags}\" -- \"$cur\") ) ;;\n"
            f"      *) COMPREPLY=( $(compgen -W \"{common_flags}\" -- \"$cur\") ) ;;\n"
            "    esac\n"
            "    return\n"
            "  fi\n"
            f"  COMPREPLY=( $(compgen -W \"{common_flags} --format --policy --trust-store --public-key --require-signature\" -- \"$cur\") )\n"
            "}\ncomplete -F _ctxproof_completions ctxproof\n"
        )
    elif args.shell == "zsh":
        script = (
            "#compdef ctxproof\n"
            "local -a _commands\n"
            f"_commands=({cmds})\n"
            "case $CURRENT in\n"
            "  2)\n"
            f"    _arguments '1:command:({cmds})'\n"
            "    ;;\n"
            "  3)\n"
            "    case ${words[2]} in\n"
            f"      agent) _values 'agent command' {agent_cmds} ;;\n"
            f"      evidence) _values 'evidence command' {evidence_cmds} ;;\n"
            f"      policy) _values 'policy command' {policy_cmds} ;;\n"
            f"      completions) _values 'shell' {shell_cmds} ;;\n"
            "      doctor) _values 'option' --json --sandbox --config --debug --non-interactive ;;\n"
            "      check|scan) _values 'option' --staged --base --range --format --annotations --profile --policy --debug --non-interactive ;;\n"
            "    esac\n"
            "    ;;\n"
            "esac\n"
        )
    else:
        script = (
            "Register-ArgumentCompleter -Native -CommandName ctxproof -ScriptBlock {\n"
            "  param($wordToComplete, $commandAst, $cursorPosition)\n"
            "  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })\n"
            "  $sub = if ($tokens.Count -ge 2) { $tokens[1] } else { '' }\n"
            "  $candidates = if ($tokens.Count -le 2 -and -not $wordToComplete.StartsWith('-')) {\n"
            f"    '{cmds}'.Split(' ')\n"
            "  } elseif ($sub -eq 'agent' -and $tokens.Count -le 3) {\n"
            f"    '{agent_cmds}'.Split(' ')\n"
            "  } elseif ($sub -eq 'evidence' -and $tokens.Count -le 3) {\n"
            f"    '{evidence_cmds}'.Split(' ')\n"
            "  } elseif ($sub -eq 'policy' -and $tokens.Count -le 3) {\n"
            f"    '{policy_cmds}'.Split(' ')\n"
            "  } elseif ($sub -eq 'completions' -and $tokens.Count -le 3) {\n"
            f"    '{shell_cmds}'.Split(' ')\n"
            "  } else {\n"
            f"    '{common_flags} --annotations --sandbox --format --policy --trust-store --public-key --require-signature'.Split(' ')\n"
            "  }\n"
            "  $candidates | Where-Object { $_ -like \"$wordToComplete*\" } | "
            "ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n"
            "}\n"
        )
    _write_stdout(script)
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root = find_repo_root(_resolve_start(args.directory))
        config = load_config(root, args.config)
        policy = _load_optional_policy(args, root)
        trust_store_arg = getattr(args, "trust_store", None) or (policy.trust_store if (policy and policy.active) else None)
        trust_store = load_trust_store(Path(trust_store_arg).expanduser()) if trust_store_arg else None
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)
    return run_server(root, config, policy=policy, trust_store=trust_store)


def _cmd_map(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        use_cache = not bool(getattr(args, "no_cache", False))
        cache = (
            VerificationCache(default_cache_dir(root), enabled=True, config_digest=config_digest(config))
            if use_cache
            else None
        )
        sym_map = build_symbol_map(root, config=config, cache=cache)
        payload = query_symbol_map(
            sym_map,
            symbol=args.symbol,
            path=args.path,
            limit=args.limit,
            max_tokens=args.budget,
        )
        output = render_symbol_map(payload, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="symbol map", debug=debug)
    return failure if failure is not None else 0


def _cmd_context(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        changes = collect_changes(
            root,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            excludes=config.exclude,
        )
        use_cache = not bool(getattr(args, "no_cache", False))
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            policy=policy,
            use_cache=use_cache,
        )
        opt = optimize_context(
            root,
            changes,
            config=config,
            budget_tokens=args.budget,
            report=report,
            contract_path=args.contract,
            include_bodies=bool(args.include_bodies),
            use_cache=use_cache,
            tokenizer=args.tokenizer,
        )
        output = render_optimized_context(opt, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="context bundle", debug=debug)
    return failure if failure is not None else 0


def _cmd_rot(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    if args.repo and (args.staged or args.base or args.range_spec):
        return _fail("--repo cannot be combined with --staged, --base, or --range", debug=debug)
    try:
        root, config = _load_repo_and_config(args)
        fail_on = resolve_fail_on(args.fail_on, config.fail_on, config.profile)
        changes = (
            None
            if args.repo
            else collect_changes(
                root,
                staged=args.staged,
                base=args.base,
                range_spec=args.range_spec,
                excludes=config.exclude,
            )
        )
        rep = detect_context_rot(root, changes=changes, config=config, full_repo=bool(args.repo))
        output = render_context_rot(rep, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="context rot report", debug=debug)
    if failure is not None:
        return failure
    if fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return 1 if any(SEVERITY_ORDER.get(i.severity, 0) >= threshold for i in rep.issues) else 0


def _cmd_instructions(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        validate_fail_on(args.fail_on)
        rep = validate_instructions(
            root,
            config=config,
            fail_on=args.fail_on,
            max_tokens_warning=args.max_tokens_warning,
        )
        output = render_instructions_report(rep, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="instructions report", debug=debug)
    if failure is not None:
        return failure
    return 1 if rep.result == "fail" else 0


def _cmd_docs_repair(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        changes = collect_changes(
            root,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            excludes=config.exclude,
        )
        plan = plan_doc_repairs(root, changes, config=config)
        res = apply_doc_repairs(root, plan, apply=bool(args.apply))
        output = render_doc_repair(res, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="documentation repair report", debug=debug)
    return failure if failure is not None else 0


def _cmd_format(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, config = _load_repo_and_config(args)
        policy = _load_optional_policy(args, root)
        changes = collect_changes(
            root,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            excludes=config.exclude,
        )
        exec_pol: ExecutionPolicy | None = None
        if args.tool != "builtin":
            allowed_exec = bool(args.allow_tools) and (
                policy is None or not policy.active or policy.allow_execution
            )
            exec_pol = ExecutionPolicy(
                allow_execution=allowed_exec,
                require_sandbox=bool(args.require_sandbox),
            )
        res = run_diff_format(
            root,
            changes,
            config=config,
            tool=args.tool,
            apply=bool(args.apply),
            allow_tools=bool(args.allow_tools),
            execution_policy=exec_pol,
        )
        output = render_diff_format(res, args.format)
    except (ValueError, *_DOMAIN_ERRORS) as exc:
        return _fail(exc, debug=debug)
    failure = _emit(output, args.output, fmt=args.format, label="diff-format report", debug=debug)
    if failure is not None:
        return failure
    return 0 if res.clean else 1


def _cmd_hook_claude_stop(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        if args.stdin_file:
            p = Path(args.stdin_file).expanduser()
            if not p.is_file():
                raise HookError(f"hook payload file not found: {p}")
            if p.stat().st_size > DEFAULT_BUDGET.max_config_bytes:
                raise HookError(f"hook payload file exceeds {DEFAULT_BUDGET.max_config_bytes} byte limit")
            payload: dict[str, object] | str = p.read_text(encoding="utf-8", errors="replace")
        else:
            payload = read_claude_hook_stdin()
        root: Path | None = None
        try:
            root = find_repo_root(_resolve_start(args.directory))
        except GitError:
            root = None
        config = load_config(root, args.config) if root is not None else Config()
        policy = _load_optional_policy(args, root)
        dec = evaluate_claude_stop_hook(
            payload,
            root=root,
            config=config,
            contract_path=args.contract,
            policy=policy,
            verify_message=bool(args.verify_message),
            check_rot=bool(args.check_rot),
            fail_on=args.fail_on,
            max_blocks=args.max_blocks,
        )
    except OSError as exc:
        return _fail(f"cannot read hook payload: {exc}", debug=debug)
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)

    if args.format == "json":
        _write_stdout(json.dumps(dec.to_claude_json(), ensure_ascii=False) + "\n")
    else:
        lines = [
            f"ctxproof claude-stop · decision={dec.decision}",
            f"  findings={dec.findings_count} rot={dec.rot_count} blocked={dec.blocked_count}",
        ]
        if dec.reason:
            lines.append(f"  reason: {dec.reason}")
        _write_stdout("\n".join(lines) + "\n")
    return dec.exit_code


def _cmd_hook_install_claude(args: argparse.Namespace) -> int:
    debug = _is_debug(args)
    try:
        root, _ = _load_repo_and_config(args)
        info = install_claude_hook(
            root,
            apply=bool(args.apply),
            target_rel=args.target,
            command=args.hook_exec_command,
        )
    except _DOMAIN_ERRORS as exc:
        return _fail(exc, debug=debug)

    if args.format == "json":
        _write_stdout(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    else:
        mode = "applied" if info["applied"] else "dry-run"
        state = "already installed" if info["already_installed"] else ("updated" if info["applied"] else "preview")
        _write_stdout(
            f"ctxproof hook install-claude ({mode}: {state})\n"
            f"  Target  {info['target']}\n"
            + json.dumps(info["config"], indent=2, ensure_ascii=False)
            + "\n"
        )
    return 0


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
            if args.agent_command == "extract-contract":
                return _cmd_agent_extract_contract(args)
        if args.command == "evidence":
            if args.evidence_command == "create":
                return _cmd_evidence_create(args)
            if args.evidence_command == "verify":
                return _cmd_evidence_verify(args)
            if args.evidence_command == "keygen":
                return _cmd_evidence_keygen(args)
            if args.evidence_command == "sign":
                return _cmd_evidence_sign(args)
            if args.evidence_command == "bundle":
                return _cmd_evidence_bundle(args)
            if args.evidence_command == "verify-bundle":
                return _cmd_evidence_verify_bundle(args)
        if args.command == "policy":
            if args.policy_command == "check":
                return _cmd_policy_check(args)
            if args.policy_command == "sign":
                return _cmd_policy_sign(args)
        if args.command == "map":
            return _cmd_map(args)
        if args.command in ("context", "pack"):
            return _cmd_context(args)
        if args.command == "rot":
            return _cmd_rot(args)
        if args.command == "instructions":
            return _cmd_instructions(args)
        if args.command == "docs":
            if args.docs_command == "repair":
                return _cmd_docs_repair(args)
        if args.command == "format":
            return _cmd_format(args)
        if args.command == "hook":
            if args.hook_command == "claude-stop":
                return _cmd_hook_claude_stop(args)
            if args.hook_command == "install-claude":
                return _cmd_hook_install_claude(args)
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
    except Exception as exc:
        return _fail(exc, debug=_is_debug(args))
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
