"""DOC rules: documentation drift and context consistency."""

from __future__ import annotations

import re

from .. import mdlinks
from ..paths import is_code_path, is_doc_path, is_test_path, suffix
from . import make

_FUNCTION_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"^\s*class\s+([A-Za-z_]\w*)\b"),
)
_JS_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*"
        r"([A-Za-z_$][\w$]*)\s*\("
    ),
    re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b"
    ),
    re.compile(
        r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
    ),
    re.compile(
        r"^\s*(?:export\s+)?(?:declare\s+)?(?:interface|type|enum)\s+([A-Za-z_$][\w$]*)\b"
    ),
)
_GO_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[\(\[]"),
    re.compile(r"^\s*type\s+([A-Z]\w*)\s+(?:struct|interface)\b"),
)
_TYPE_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|sealed|"
        r"abstract|partial|readonly|file|final|open|data|inner|value|case|annotation)\s+)*"
        r"(?:class|interface|struct|enum|record|object|trait|protocol|actor)\s+([A-Z_]\w*)"
    ),
)
_RUBY_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:def|class|module)\s+(?:self\.)?([A-Za-z_]\w*[?!]?)"),
)
_PHP_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:(?:public|private|protected|static|abstract|final)\s+)*"
        r"(?:function|class|interface|trait|enum)\s+([A-Za-z_]\w*)"
    ),
)
_RUST_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?"
        r"(?:fn|struct|enum|trait|type)\s+([A-Za-z_]\w*)"
    ),
)
_SWIFT_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:(?:public|private|fileprivate|internal|open|final|static|class)\s+)*"
        r"(?:func|class|struct|enum|protocol|actor)\s+([A-Za-z_]\w*)"
    ),
)
_SCALA_DEFS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:(?:private|protected|override|final|sealed|abstract|case)\s+)*"
        r"(?:def|class|object|trait|enum)\s+([A-Za-z_]\w*)"
    ),
)

_DEFS_BY_SUFFIX: dict[str, tuple[re.Pattern[str], ...]] = {
    ".py": _FUNCTION_DEFS,
    ".pyi": _FUNCTION_DEFS,
    ".js": _JS_DEFS,
    ".mjs": _JS_DEFS,
    ".cjs": _JS_DEFS,
    ".jsx": _JS_DEFS,
    ".ts": _JS_DEFS,
    ".tsx": _JS_DEFS,
    ".go": _GO_DEFS,
    ".cs": _TYPE_DEFS,
    ".java": _TYPE_DEFS,
    ".kt": _TYPE_DEFS,
    ".kts": _TYPE_DEFS,
    ".rb": _RUBY_DEFS,
    ".php": _PHP_DEFS,
    ".rs": _RUST_DEFS,
    ".swift": _SWIFT_DEFS,
    ".scala": _SCALA_DEFS,
}

_SKIP_SYMBOLS = frozenset(
    {"main", "init", "call", "test", "setup", "teardown", "setUp", "tearDown"}
)

_FLAG_RE = re.compile(r"(?<![\w-])--([a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?![\w-])")


def _patterns_for(path: str) -> tuple[re.Pattern[str], ...]:
    return _DEFS_BY_SUFFIX.get(suffix(path), ())


def _defs_in_line(line: str, patterns: tuple[re.Pattern[str], ...]) -> list[str]:
    names: list[str] = []
    for pattern in patterns:
        match = pattern.match(line)
        if match:
            names.append(match.group(1))
    return names


def defined_symbols_in_text(path: str, text: str) -> list[str]:
    """Return definition names found by the public line-pattern extractors."""

    patterns = _patterns_for(path)
    if not patterns:
        return []
    names: list[str] = []
    for line in text.split("\n"):
        names.extend(_defs_in_line(line, patterns))
    return names


def supports_symbol_extraction(path: str) -> bool:
    """Return True when a line-pattern symbol extractor exists for ``path``."""

    return bool(_patterns_for(path))


def _valid_symbol(name: str) -> bool:
    return len(name) >= 4 and not name.startswith("__") and name not in _SKIP_SYMBOLS


def _name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w$]){re.escape(name)}(?![\w$])")


def _repo_defined_symbols(ctx) -> set[str]:
    defined: set[str] = set()
    for path in ctx.code_files():
        if is_test_path(path):
            continue
        patterns = _patterns_for(path)
        if not patterns:
            continue
        for _, line in ctx.read_lines(path):
            defined.update(_defs_in_line(line, patterns))
    return defined


def _removed_symbols(ctx) -> set[str]:
    candidates: set[str] = set()
    for change in ctx.changed_files:
        patterns = _patterns_for(change.path)
        if not patterns:
            continue
        for line in change.removed:
            for name in _defs_in_line(line.text, patterns):
                if _valid_symbol(name):
                    candidates.add(name)
    if not candidates:
        return set()
    still_defined = _repo_defined_symbols(ctx)
    return {name for name in candidates if name not in still_defined}


def check_doc001(ctx) -> list:
    findings = []
    for change in ctx.changed_files:
        if change.is_deleted or not is_doc_path(change.path):
            continue
        if suffix(change.path) == ".rst":
            continue
        text = ctx.read_text(change.path)
        if text is None:
            continue
        reported: set[tuple[int, str]] = set()
        for number, raw in mdlinks.iter_links(text):
            target = mdlinks.clean_target(raw)
            if target is None:
                continue
            resolved = mdlinks.resolve_relative(change.path, target)
            if resolved is None:
                message = f"broken relative link: {target} (escapes repository)"
            elif not ctx.path_exists(resolved):
                message = f"broken relative link: {target}"
            else:
                continue
            key = (number, message)
            if key in reported:
                continue
            reported.add(key)
            findings.append(make("DOC001", message, file=change.path, line=number))
    return findings


def check_doc002(ctx) -> list:
    removed = _removed_symbols(ctx)
    if not removed:
        return []
    patterns = {name: _name_pattern(name) for name in removed}
    findings = []
    for doc in ctx.doc_files():
        text = ctx.read_text(doc)
        if text is None:
            continue
        pending = set(removed)
        for number, line in enumerate(text.split("\n"), start=1):
            if not pending:
                break
            for name in list(pending):
                if name in line and patterns[name].search(line):
                    findings.append(
                        make(
                            "DOC002",
                            f"documentation mentions removed symbol '{name}'",
                            file=doc,
                            line=number,
                        )
                    )
                    pending.discard(name)
    return findings


def check_doc003(ctx) -> list:
    code_changed = [
        change.path
        for change in ctx.changed_files
        if is_code_path(change.path)
        and not is_test_path(change.path)
        and (change.changed_lines > 0 or change.status == "added")
    ]
    if not code_changed:
        return []
    docs_changed = [
        change
        for change in ctx.changed_files
        if is_doc_path(change.path)
        and (change.changed_lines > 0 or change.status == "added" or change.is_deleted)
    ]
    if docs_changed:
        return []
    sample = ", ".join(code_changed[:3])
    if len(code_changed) > 3:
        sample += ", ..."
    return [
        make(
            "DOC003",
            f"{len(code_changed)} source file(s) changed without a documentation update "
            f"({sample})",
        )
    ]


def check_doc004(ctx) -> list:
    candidates: set[str] = set()
    for change in ctx.changed_files:
        if not is_code_path(change.path):
            continue
        for line in change.removed:
            for match in _FLAG_RE.finditer(line.text):
                candidates.add(match.group(0))
    if not candidates:
        return []

    pending = set(candidates)
    patterns = {flag: re.compile(rf"(?<![\w-]){re.escape(flag)}(?![\w-])") for flag in candidates}
    for path in ctx.code_files():
        if not pending:
            break
        text = ctx.read_text(path)
        if text is None:
            continue
        for flag in list(pending):
            if flag in text and patterns[flag].search(text):
                pending.discard(flag)
    if not pending:
        return []

    findings = []
    for doc in ctx.doc_files():
        text = ctx.read_text(doc)
        if text is None:
            continue
        pending_doc = set(pending)
        for number, line in enumerate(text.split("\n"), start=1):
            if not pending_doc:
                break
            for flag in list(pending_doc):
                if flag in line and patterns[flag].search(line):
                    findings.append(
                        make(
                            "DOC004",
                            f"documentation still advertises removed flag '{flag}'",
                            file=doc,
                            line=number,
                        )
                    )
                    pending_doc.discard(flag)
    return findings


def check_doc005(ctx) -> list:
    removed_paths: set[str] = set()
    for change in ctx.changed_files:
        if change.is_deleted:
            removed_paths.add(change.path)
        elif change.status == "renamed" and change.old_path:
            removed_paths.add(change.old_path)
    if not removed_paths:
        return []

    changed = ctx.changed_paths()
    findings = []
    for doc in ctx.doc_files():
        if doc in changed or suffix(doc) == ".rst":
            continue
        text = ctx.read_text(doc)
        if text is None:
            continue
        reported: set[str] = set()
        for number, raw in mdlinks.iter_links(text):
            target = mdlinks.clean_target(raw)
            if target is None:
                continue
            resolved = mdlinks.resolve_relative(doc, target)
            if resolved is None or resolved not in removed_paths or resolved in reported:
                continue
            reported.add(resolved)
            findings.append(
                make(
                    "DOC005",
                    f"documentation links to removed path: {resolved}",
                    file=doc,
                    line=number,
                )
            )
    return findings
