"""Parser for unified git diffs into :class:`~ctxproof.model.FileChange` objects.

The parser targets the output of ``git diff --unified=0 --src-prefix=a/
--dst-prefix=b/ --find-renames``. It is deliberately independent from git so
it can be unit-tested with hand-written fixtures.
"""

from __future__ import annotations

import re

from .model import FileChange, Line

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_ESCAPE_BYTES: dict[str, bytes] = {
    "a": b"\a",
    "b": b"\b",
    "f": b"\f",
    "n": b"\n",
    "r": b"\r",
    "t": b"\t",
    "v": b"\v",
    "\\": b"\\",
    '"': b'"',
}
_OCTAL = "01234567"


def _read_quoted(text: str, start: int = 0) -> tuple[str, int]:
    """Decode a C-quoted git path starting at ``start``.

    Returns the decoded path and the index just after the closing quote.
    Octal escapes are collected as bytes before UTF-8 decoding, which mirrors
    how git encodes non-ASCII bytes inside quoted paths.
    """

    if start >= len(text) or text[start] != '"':
        return text[start:], len(text)
    out = bytearray()
    i = start + 1
    size = len(text)
    while i < size:
        ch = text[i]
        if ch == '"':
            return out.decode("utf-8", errors="replace"), i + 1
        if ch != "\\":
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        i += 1
        if i >= size:
            break
        esc = text[i]
        i += 1
        if esc in _ESCAPE_BYTES:
            out.extend(_ESCAPE_BYTES[esc])
        elif esc in _OCTAL:
            digits = esc
            while i < size and len(digits) < 3 and text[i] in _OCTAL:
                digits += text[i]
                i += 1
            out.append(int(digits, 8) & 0xFF)
        else:
            out.extend(esc.encode("utf-8"))
    return out.decode("utf-8", errors="replace"), size


def _unquote(token: str) -> str:
    """Decode a path token that may or may not be C-quoted."""

    if len(token) >= 2 and token.startswith('"') and token.endswith('"'):
        decoded, _ = _read_quoted(token, 0)
        return decoded
    return token


def _strip_prefix(path: str, prefix: str) -> str:
    return path[len(prefix) :] if path.startswith(prefix) else path


def _parse_header_paths(rest: str) -> tuple[str | None, str | None]:
    """Extract paths from the ``diff --git <a> <b>`` header."""

    rest = rest.strip()
    if not rest:
        return None, None
    if rest.startswith('"'):
        first, index = _read_quoted(rest, 0)
        remainder = rest[index:].lstrip()
        if remainder.startswith('"'):
            second, _ = _read_quoted(remainder, 0)
        else:
            second = remainder
        return _strip_prefix(first, "a/"), _strip_prefix(second, "b/")

    # Common case: "a/<path> b/<path>" with the same path on both sides.
    size = len(rest)
    if size >= 5 and (size - 5) % 2 == 0:
        half = (size - 5) // 2
        left = rest[2 : 2 + half]
        if (
            rest.startswith("a/")
            and rest[2 + half : 5 + half] == " b/"
            and rest[5 + half :] == left
        ):
            return left, left
    split = rest.find(" b/")
    if split != -1 and rest.startswith("a/"):
        old = _unquote(rest[2:split])
        new = _unquote(rest[split + 3 :])
        return old, new
    return None, None


def _parse_side_path(raw: str) -> str | None:
    """Parse the path after ``--- `` or ``+++ ``; ``None`` means /dev/null."""

    token = raw[4:]
    if token.startswith('"'):
        path, _ = _read_quoted(token, 0)
    else:
        path = token
    if path == "/dev/null":
        return None
    return path


class _FileState:
    """Mutable accumulator for one file block of the diff."""

    def __init__(self) -> None:
        self.header_old: str | None = None
        self.header_new: str | None = None
        self.old_path: str | None = None
        self.new_path: str | None = None
        self.rename_from: str | None = None
        self.rename_to: str | None = None
        self.copy_from: str | None = None
        self.copy_to: str | None = None
        self.new_file = False
        self.deleted_file = False
        self.binary = False
        self.similarity: int | None = None
        self.added: list[Line] = []
        self.removed: list[Line] = []
        self.in_hunk = False
        self.old_no = 0
        self.new_no = 0

    def finalize(self) -> FileChange | None:
        old = self.old_path or self.rename_from or self.copy_from or self.header_old
        new = self.new_path or self.rename_to or self.copy_to or self.header_new

        if self.new_file:
            status = "added"
            path = new or old
            old_path = None
        elif self.deleted_file:
            status = "deleted"
            path = old or new
            old_path = None
        elif self.rename_from is not None or self.rename_to is not None:
            status = "renamed"
            path = new or old
            old_path = old if old and old != path else None
        elif self.copy_from is not None or self.copy_to is not None:
            status = "added"
            path = new or old
            old_path = old if old and old != path else None
        else:
            status = "modified"
            path = new or old
            old_path = old if old and old != path else None

        if path is None:
            return None
        return FileChange(
            path=path,
            status=status,
            old_path=old_path,
            added=self.added,
            removed=self.removed,
            binary=self.binary,
            similarity=self.similarity,
        )


def parse_unified_diff(text: str) -> list[FileChange]:
    """Parse the output of ``git diff`` into a list of file changes.

    Blank input yields an empty list. Lines inside a hunk are treated as
    content even when they look like headers (for example an added line whose
    text starts with ``++ ``).
    """

    files: list[FileChange] = []
    if not text:
        return files

    raw_lines = text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    state: _FileState | None = None
    for raw in raw_lines:
        line = raw[:-1] if raw.endswith("\r") else raw

        if line.startswith("diff --git "):
            if state is not None:
                change = state.finalize()
                if change is not None:
                    files.append(change)
            state = _FileState()
            state.header_old, state.header_new = _parse_header_paths(line[len("diff --git ") :])
            continue

        if state is None:
            continue

        if state.in_hunk:
            if line.startswith("@@"):
                match = _HUNK_RE.match(line)
                if match:
                    state.old_no = int(match.group(1))
                    state.new_no = int(match.group(3))
                    continue
                state.in_hunk = False
                continue
            if line.startswith("+"):
                state.added.append(Line(state.new_no, line[1:]))
                state.new_no += 1
                continue
            if line.startswith("-"):
                state.removed.append(Line(state.old_no, line[1:]))
                state.old_no += 1
                continue
            if line.startswith(" "):
                state.old_no += 1
                state.new_no += 1
                continue
            if line.startswith("\\"):
                continue
            # Any other line (for example a stray empty line) ends the hunk.
            state.in_hunk = False

        if line.startswith("@@"):
            match = _HUNK_RE.match(line)
            if match:
                state.old_no = int(match.group(1))
                state.new_no = int(match.group(3))
                state.in_hunk = True
            continue
        if line.startswith("new file mode "):
            state.new_file = True
        elif line.startswith("deleted file mode "):
            state.deleted_file = True
        elif line.startswith("rename from "):
            state.rename_from = _unquote(line[len("rename from ") :])
        elif line.startswith("rename to "):
            state.rename_to = _unquote(line[len("rename to ") :])
        elif line.startswith("copy from "):
            state.copy_from = _unquote(line[len("copy from ") :])
        elif line.startswith("copy to "):
            state.copy_to = _unquote(line[len("copy to ") :])
        elif line.startswith("similarity index "):
            digits = line[len("similarity index ") :].rstrip("%").strip()
            if digits.isdigit():
                state.similarity = int(digits)
        elif line.startswith("Binary files ") or line == "GIT binary patch":
            state.binary = True
        elif line.startswith("--- "):
            path = _parse_side_path(line)
            if path is None:
                state.new_file = True
            else:
                state.old_path = _strip_prefix(path, "a/")
        elif line.startswith("+++ "):
            path = _parse_side_path(line)
            if path is None:
                state.deleted_file = True
            else:
                state.new_path = _strip_prefix(path, "b/")

    if state is not None:
        change = state.finalize()
        if change is not None:
            files.append(change)
    return files
