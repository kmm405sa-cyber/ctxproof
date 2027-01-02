"""RSK, DEP and REPO rules: change size, supply-chain manifests, lockfiles, and repo hygiene."""

from __future__ import annotations

import posixpath
import re

from . import make

_LOCKFILE_MANIFESTS: dict[str, tuple[str, ...]] = {
    "package-lock.json": ("package.json",),
    "npm-shrinkwrap.json": ("package.json",),
    "yarn.lock": ("package.json",),
    "pnpm-lock.yaml": ("package.json",),
    "bun.lock": ("package.json",),
    "bun.lockb": ("package.json",),
    "cargo.lock": ("cargo.toml",),
    "poetry.lock": ("pyproject.toml",),
    "uv.lock": ("pyproject.toml",),
    "pdm.lock": ("pyproject.toml",),
    "pipfile.lock": ("pipfile",),
    "go.sum": ("go.mod",),
    "gemfile.lock": ("gemfile",),
    "composer.lock": ("composer.json",),
    "gradle.lockfile": ("build.gradle", "build.gradle.kts"),
    "pubspec.lock": ("pubspec.yaml",),
    "podfile.lock": ("podfile",),
    "cartfile.resolved": ("cartfile",),
    "package.resolved": ("package.swift",),
    "flake.lock": ("flake.nix",),
    "mix.lock": ("mix.exs",),
    "conan.lock": ("conanfile.txt", "conanfile.py"),
    "deno.lock": ("deno.json", "deno.jsonc"),
    "paket.lock": ("paket.dependencies",),
}
_NUGET_LOCKFILE = "packages.lock.json"
_README_NAMES = frozenset(
    {"readme", "readme.md", "readme.rst", "readme.txt", "readme.adoc", "readme.markdown"}
)

_MANIFEST_NAMES = frozenset({"pyproject.toml", "package.json", "cargo.toml", "go.mod"})
_MANIFEST_REQ_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_INSECURE_DEP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "plain HTTP dependency URL or package index added",
        re.compile(r"(?:git\+http://|http://[^\s\"']+|extra-index-url\s*=?\s*http://)", re.IGNORECASE),
    ),
    (
        "unpinned wildcard dependency version ('*' / 'latest') added",
        re.compile(r"""[\"']\s*(?:\*|latest)\s*[\"']"""),
    ),
    (
        "direct VCS/git dependency added without verified registry pin",
        re.compile(r"\bgit\+(?:https|ssh)://[^\s\"']+"),
    ),
)


def _is_dependency_manifest(path: str) -> bool:
    name = posixpath.basename(path).lower()
    return name in _MANIFEST_NAMES or bool(_MANIFEST_REQ_RE.match(name))


def check_rsk001(ctx) -> list:
    files_changed = ctx.changes.files_changed
    changed_lines = ctx.changes.added + ctx.changes.removed
    over_files = files_changed > ctx.config.max_files
    over_lines = changed_lines > ctx.config.max_lines
    if not (over_files or over_lines):
        return []
    return [
        make(
            "RSK001",
            f"change touches {files_changed} files and {changed_lines} changed lines "
            f"(limits: {ctx.config.max_files} files, {ctx.config.max_lines} lines)",
        )
    ]


def check_dep001(ctx) -> list:
    changed_paths = [change.path for change in ctx.changed_files]
    changed_basenames = {posixpath.basename(path).lower() for path in changed_paths}
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted:
            continue
        name = posixpath.basename(change.path).lower()
        if name == _NUGET_LOCKFILE:
            directory = posixpath.dirname(change.path)
            has_project = any(
                posixpath.dirname(path.lower()) == directory.lower()
                and path.lower().endswith(".csproj")
                for path in changed_paths
            )
            if not has_project:
                findings.append(
                    make(
                        "DEP001",
                        "lockfile changed without a matching manifest "
                        "(*.csproj in the same directory)",
                        file=change.path,
                    )
                )
            continue
        manifests = _LOCKFILE_MANIFESTS.get(name)
        if manifests is None:
            continue
        if any(manifest in changed_basenames for manifest in manifests):
            continue
        findings.append(
            make(
                "DEP001",
                "lockfile changed without a matching manifest "
                f"({', '.join(manifests)})",
                file=change.path,
            )
        )
    return findings


def check_dep002(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or not _is_dependency_manifest(change.path):
            continue
        for line in change.added:
            text = line.text.strip()
            if not text or text.startswith("#"):
                continue
            for detail, pattern in _INSECURE_DEP_PATTERNS:
                if pattern.search(text):
                    findings.append(
                        make("DEP002", detail, file=change.path, line=line.number)
                    )
                    break
    return findings


def check_repo001(ctx) -> list:
    for path in ctx.repo_files():
        if "/" not in path and path.lower() in _README_NAMES:
            return []
    return [make("REPO001", "repository has no root README file")]
