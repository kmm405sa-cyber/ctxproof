"""Command-line interface for ctxproof."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .catalog import RULES, SEVERITY_LABEL, rules_in_display_order
from .config import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG_TEMPLATE,
    ConfigError,
    load_config,
)
from .gitio import GitError, find_repo_root
from .model import FAIL_THRESHOLDS, FORMAT_CHOICES, Report
from .render import render
from .scanner import scan

_EPILOG = """\
exit codes:
  0  no findings at or above the failure threshold
  1  findings at or above the failure threshold
  2  usage, git or configuration error

examples:
  ctxproof check                       verify uncommitted changes
  ctxproof check --staged              verify staged changes before a commit
  ctxproof check --base origin/main    verify a feature branch in CI
  ctxproof check --format json         machine-readable output
  ctxproof check --format sarif -o ctxproof.sarif
  ctxproof rules                       list every rule
  ctxproof explain SP001               explain a single rule
  ctxproof init                        create a .ctxproof.toml file
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctxproof",
        description=(
            "Offline, context-aware verification for code changes. "
            "Read-only, deterministic, zero dependencies."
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
        help="verify a change set against the rule catalog",
        description=(
            "Verify changes against the enabled rules. By default the working "
            "tree is compared with HEAD, including untracked files."
        ),
    )
    source = check.add_mutually_exclusive_group()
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
    check.add_argument(
        "--config",
        metavar="PATH",
        default=None,
        help=f"configuration file to use instead of {CONFIG_FILENAME}",
    )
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
        default="error",
        help="lowest severity that produces exit code 1 (default: error)",
    )
    check.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="ANSI color mode for text output (default: auto)",
    )
    check.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors (same as --color never)",
    )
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
        description="List every rule with its ID, severity, category and title.",
    )
    rules.add_argument("--json", action="store_true", help="emit the catalog as JSON")

    explain = sub.add_parser(
        "explain",
        help="show details for one rule",
        description="Show severity, category, summary and remediation for a rule ID.",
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


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
        config = load_config(root, args.config)
        report = scan(
            root,
            config,
            staged=args.staged,
            base=args.base,
            range_spec=args.range_spec,
            fail_on=args.fail_on,
        )
    except (GitError, ConfigError) as exc:
        print(f"ctxproof: error: {exc}", file=sys.stderr)
        return 2

    if args.no_color or args.format != "text":
        use_color = False
    elif args.color == "always":
        use_color = True
    elif args.color == "never":
        use_color = False
    else:
        use_color = _auto_color()

    if args.output:
        use_color = False
    output = render(report, args.format, color=use_color)

    if args.output:
        target = Path(args.output)
        try:
            target.write_text(output, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"ctxproof: error: cannot write {target}: {exc}", file=sys.stderr)
            return 2
        print(f"ctxproof: wrote {args.format} report to {target}", file=sys.stderr)
    else:
        _write_stdout(output)

    return 1 if report.failed else 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = rules_in_display_order()
    if args.json:
        payload = [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity,
                "category": rule.category,
                "summary": rule.summary,
                "fix": rule.fix,
            }
            for rule in rules
        ]
        _write_stdout(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0

    rows = [
        (rule.id, SEVERITY_LABEL[rule.severity], rule.category, rule.title)
        for rule in rules
    ]
    headers = ("ID", "SEVERITY", "CATEGORY", "TITLE")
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
            f"ctxproof: error: unknown rule '{args.rule_id}'. "
            "Run 'ctxproof rules' to list rule IDs.",
            file=sys.stderr,
        )
        return 2
    rule = RULES[rule_id]
    lines = [
        f"{rule.id}  {rule.title}",
        "",
        f"  Severity   {rule.severity}",
        f"  Category   {rule.category} ({rule.category_title})",
        f"  Summary    {rule.summary}",
        f"  Fix        {rule.fix}",
        "",
        f"  Disable    add \"{rule.id}\" to ignore in {CONFIG_FILENAME}",
    ]
    _write_stdout("\n".join(lines) + "\n")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        root = find_repo_root(_resolve_start(args.directory))
    except GitError as exc:
        print(f"ctxproof: error: {exc}", file=sys.stderr)
        return 2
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
        print(f"ctxproof: error: cannot write {target}: {exc}", file=sys.stderr)
        return 2
    print(f"created {CONFIG_FILENAME}")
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
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "explain":
            return _cmd_explain(args)
        if args.command == "init":
            return _cmd_init(args)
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
