"""TST rules: test coverage signals derived from change paths and naming conventions."""

from __future__ import annotations

import posixpath
import re

from .. import astpy, lang_parsers
from ..paths import is_dunder_module, is_test_path, suffix
from . import make

_PY = frozenset({".py"})
_JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
_GO = frozenset({".go"})
_RB = frozenset({".rb"})
_PHP = frozenset({".php"})
_JAVA = frozenset({".java"})
_KOTLIN = frozenset({".kt", ".kts"})
_CS = frozenset({".cs"})
_TESTABLE = _PY | _JS | _GO | _RB | _PHP | _JAVA | _KOTLIN | _CS

_SKIP_DIRS = frozenset({"examples", "example", "samples", "sample", "docs", "doc"})
_SKIP_BASENAMES = frozenset(
    {
        "setup.py",
        "conftest.py",
        "manage.py",
        "noxfile.py",
        "fabfile.py",
        "gulpfile.js",
        "gruntfile.js",
        "main.py",
        "main.go",
        "app.py",
        "wsgi.py",
        "asgi.py",
        "index.js",
        "index.jsx",
        "index.ts",
        "index.tsx",
        "index.mjs",
        "index.cjs",
        "__init__.py",
        "__main__.py",
    }
)
_JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_SKIP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unittest skip decorator", re.compile(r"^\s*@(?:unittest\.)?skip(?:If|Unless)?\s*\(")),
    ("pytest skip marker", re.compile(r"^\s*@pytest\.mark\.skip(?:if)?\s*\(")),
    ("pytest.skip call", re.compile(r"\bpytest\.skip\s*\(")),
    ("unittest skipTest call", re.compile(r"\bself\.skipTest\s*\(")),
    ("Jest/Mocha/Vitest skip", re.compile(r"\b(?:describe|it|test)\.skip\s*\(")),
    ("Jest/Mocha/Vitest x-prefixed test", re.compile(r"^\s*(?:xit|xdescribe|xtest)\s*\(")),
    ("JUnit @Disabled", re.compile(r"^\s*@Disabled\b")),
    ("JUnit @Ignore", re.compile(r"^\s*@Ignore\b")),
    ("xUnit [Fact(Skip=...)]", re.compile(r"\[(?:Fact|Theory)\s*\([^]]*Skip\s*=")),
    ("NUnit [Ignore]", re.compile(r"^\s*\[Ignore\b")),
    ("Go t.Skip call", re.compile(r"\b[tbf]\.Skip(?:f|Now)?\s*\(")),
    ("Rust #[ignore]", re.compile(r"#\[\s*ignore\b")),
    ("RSpec pending/xit", re.compile(r"^\s*(?:xit|pending)\b")),
    ("PHP markTestSkipped", re.compile(r"\bmarkTestSkipped\s*\(")),
)

_GO_ARCH_SUFFIXES = (
    "_linux",
    "_darwin",
    "_windows",
    "_freebsd",
    "_amd64",
    "_arm64",
    "_386",
    "_arm",
)


class _TestIndex:
    """Pre-computed repository lookup structures for test candidate matching."""

    def __init__(self, ctx) -> None:
        files = ctx.repo_files()
        self.exact = ctx.repo_file_set()
        self.basenames = {posixpath.basename(path).lower() for path in files}
        self.test_basenames = {
            posixpath.basename(path).lower() for path in files if is_test_path(path)
        }


def _variants(stem: str, ext: str) -> list[str]:
    variants = [stem]
    if ext in _JS and "." in stem:
        first = stem.split(".", 1)[0]
        if first and first not in variants:
            variants.append(first)
    if ext in _GO:
        for arch in _GO_ARCH_SUFFIXES:
            if stem.endswith(arch) and len(stem) > len(arch):
                base = stem[: -len(arch)]
                if base not in variants:
                    variants.append(base)
    return variants


def _go_candidates(path: str, stem: str) -> list[str]:
    directory = posixpath.dirname(path)
    names: list[str] = []
    for variant in _variants(stem, ".go"):
        filename = f"{variant}_test.go"
        names.append(posixpath.join(directory, filename) if directory else filename)
    return names


def _candidate_basenames(stem: str, ext: str) -> set[str]:
    names: set[str] = set()
    for variant in _variants(stem, ext):
        low = variant.lower()
        if ext in _PY:
            names.add(f"test_{low}.py")
            names.add(f"{low}_test.py")
        elif ext in _JS:
            for test_ext in _JS_EXTS:
                names.add(f"{low}.test{test_ext}")
                names.add(f"{low}.spec{test_ext}")
                names.add(f"{low}_test{test_ext}")
                names.add(f"{low}.tests{test_ext}")
        elif ext in _RB:
            names.add(f"{low}_spec.rb")
            names.add(f"{low}_test.rb")
            names.add(f"test_{low}.rb")
        elif ext in _PHP:
            names.add(f"{low}test.php")
            names.add(f"test{low}.php")
        elif ext in _JAVA:
            names.add(f"{low}test.java")
            names.add(f"{low}tests.java")
            names.add(f"{low}it.java")
            names.add(f"test{low}.java")
        elif ext in _KOTLIN:
            names.add(f"{low}test.kt")
            names.add(f"{low}tests.kt")
            names.add(f"test{low}.kt")
        elif ext in _CS:
            names.add(f"{low}test.cs")
            names.add(f"{low}tests.cs")
            names.add(f"{low}spec.cs")
            names.add(f"{low}specs.cs")
    return names


def _has_matching_test(path: str, ext: str, stem: str, index: _TestIndex) -> bool:
    if ext in _GO:
        return any(candidate in index.exact for candidate in _go_candidates(path, stem))
    if _candidate_basenames(stem, ext) & index.basenames:
        return True
    if ext in _JS:
        for variant in _variants(stem, ext):
            low = variant.lower()
            for test_ext in _JS_EXTS:
                if f"{low}{test_ext}" in index.test_basenames:
                    return True
    return False


def _skipped_source(path: str) -> bool:
    parts = path.lower().split("/")[:-1]
    if any(part in _SKIP_DIRS for part in parts):
        return True
    name = posixpath.basename(path).lower()
    if name in _SKIP_BASENAMES:
        return True
    if suffix(path) in _JS and (
        name.endswith(".d.ts")
        or ".config." in name
        or ".stories." in name
        or ".min." in name
    ):
        return True
    return False


def check_tst001(ctx) -> list:
    index = _TestIndex(ctx)
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted:
            continue
        path = change.path
        ext = suffix(path)
        if ext not in _TESTABLE:
            continue
        if is_test_path(path) or is_dunder_module(path) or _skipped_source(path):
            continue
        if change.changed_lines == 0 and change.status != "added":
            continue
        name = posixpath.basename(path)
        stem = name[: -len(ext)]
        if not _has_matching_test(path, ext, stem, index):
            findings.append(
                make(
                    "TST001",
                    f"no matching test file found for '{name}'",
                    file=path,
                )
            )
    return findings


def _is_comment_line(text: str) -> bool:
    stripped = text.lstrip()
    if stripped.startswith("#["):
        # Rust attributes such as #[ignore] are code, not comments.
        return False
    return stripped.startswith(("#", "//", "/*", "*", "--"))


def check_tst003(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or not is_test_path(change.path):
            continue
        if not (change.added or change.status == "added"):
            continue
        for line in change.added:
            text = line.text
            if not text.strip() or _is_comment_line(text):
                continue
            for label, pattern in _SKIP_PATTERNS:
                if pattern.search(text):
                    findings.append(
                        make(
                            "TST003",
                            f"test disabled with {label} added",
                            file=change.path,
                            line=line.number,
                        )
                    )
                    break
    return findings


def check_tst002(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted and is_test_path(change.path):
            findings.append(make("TST002", "test file was deleted", file=change.path))
        elif (
            change.status == "renamed"
            and change.old_path
            and is_test_path(change.old_path)
            and not is_test_path(change.path)
        ):
            findings.append(
                make(
                    "TST002",
                    f"test file renamed to non-test path: {change.path}",
                    file=change.path,
                )
            )
    return findings


def check_tst004(ctx) -> list:
    """Report tautological or vacuous assertions added to test files."""
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or not is_test_path(change.path):
            continue
        if not (change.added or change.status == "added"):
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        added_lines = {line.number for line in change.added}
        ext = suffix(change.path)
        if ext in _PY:
            parsed = astpy.parse_source(text)
            if parsed.tree is None:
                continue
            for item in astpy.weak_test_assertions(parsed.tree):
                line_no = int(item["line"])
                if change.status != "added" and line_no not in added_lines:
                    continue
                findings.append(
                    make("TST004", str(item["detail"]), file=change.path, line=line_no)
                )
            continue

        if lang_parsers.detect_language(change.path) != "unknown":
            syn = lang_parsers.analyze_syntax(change.path, text)
            for weak in syn.weak_assertions:
                if change.status != "added" and weak.line not in added_lines:
                    continue
                findings.append(make("TST004", weak.detail, file=change.path, line=weak.line))
    return findings
