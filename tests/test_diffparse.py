"""Tests for the unified diff parser."""

from __future__ import annotations

import unittest

from ctxproof.diffparse import parse_unified_diff


class DiffParseTests(unittest.TestCase):
    def test_empty_input(self) -> None:
        self.assertEqual(parse_unified_diff(""), [])

    def test_modified_file_line_numbers(self) -> None:
        diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def greet(name):\n"
            "-    return \"hi \" + name\n"
            "+    return f\"hi {name}\"\n"
            "+    # trailing\n"
        )
        changes = parse_unified_diff(diff)
        self.assertEqual(len(changes), 1)
        change = changes[0]
        self.assertEqual(change.path, "src/app.py")
        self.assertEqual(change.status, "modified")
        self.assertIsNone(change.old_path)
        self.assertEqual([(line.number, line.text) for line in change.added], [(2, '    return f"hi {name}"'), (3, "    # trailing")])
        self.assertEqual([(line.number, line.text) for line in change.removed], [(2, '    return "hi " + name')])

    def test_new_file(self) -> None:
        diff = (
            "diff --git a/new.txt b/new.txt\n"
            "new file mode 100644\n"
            "index 0000000..3b18e51\n"
            "--- /dev/null\n"
            "+++ b/new.txt\n"
            "@@ -0,0 +1,2 @@\n"
            "+hello\n"
            "+world\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "new.txt")
        self.assertEqual(change.status, "added")
        self.assertTrue(change.is_new)
        self.assertEqual([line.text for line in change.added], ["hello", "world"])
        self.assertEqual([line.number for line in change.added], [1, 2])

    def test_deleted_file(self) -> None:
        diff = (
            "diff --git a/old.txt b/old.txt\n"
            "deleted file mode 100644\n"
            "index 3b18e51..0000000\n"
            "--- a/old.txt\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-hello\n"
            "-world\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "old.txt")
        self.assertEqual(change.status, "deleted")
        self.assertTrue(change.is_deleted)
        self.assertEqual([(line.number, line.text) for line in change.removed], [(1, "hello"), (2, "world")])
        self.assertEqual(change.added, [])

    def test_pure_rename(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 100%\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "src/new.py")
        self.assertEqual(change.old_path, "src/old.py")
        self.assertEqual(change.status, "renamed")
        self.assertEqual(change.similarity, 100)
        self.assertEqual(change.changed_lines, 0)

    def test_rename_with_edit(self) -> None:
        diff = (
            "diff --git a/a.txt b/b.txt\n"
            "similarity index 80%\n"
            "rename from a.txt\n"
            "rename to b.txt\n"
            "index 1111111..2222222 100644\n"
            "--- a/a.txt\n"
            "+++ b/b.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "b.txt")
        self.assertEqual(change.old_path, "a.txt")
        self.assertEqual(change.status, "renamed")
        self.assertEqual(change.similarity, 80)
        self.assertEqual([line.text for line in change.added], ["new"])
        self.assertEqual([line.text for line in change.removed], ["old"])

    def test_binary_new_file(self) -> None:
        diff = (
            "diff --git a/logo.png b/logo.png\n"
            "new file mode 100644\n"
            "index 0000000..f8b0c42\n"
            "Binary files /dev/null and b/logo.png differ\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "logo.png")
        self.assertEqual(change.status, "added")
        self.assertTrue(change.binary)
        self.assertEqual(change.added, [])

    def test_binary_modified_file(self) -> None:
        diff = (
            "diff --git a/img.bin b/img.bin\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/img.bin and b/img.bin differ\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "img.bin")
        self.assertEqual(change.status, "modified")
        self.assertTrue(change.binary)

    def test_empty_added_file(self) -> None:
        diff = (
            "diff --git a/empty.txt b/empty.txt\n"
            "new file mode 100644\n"
            "index 0000000..e69de29\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "empty.txt")
        self.assertEqual(change.status, "added")
        self.assertFalse(change.binary)

    def test_quoted_unicode_path(self) -> None:
        diff = (
            'diff --git "a/caf\\303\\251.txt" "b/caf\\303\\251.txt"\n'
            "new file mode 100644\n"
            "index 0000000..3b18e51\n"
            "--- /dev/null\n"
            '+++ "b/caf\\303\\251.txt"\n'
            "@@ -0,0 +1 @@\n"
            "+coffee\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "caf\u00e9.txt")
        self.assertEqual(change.status, "added")
        self.assertEqual([line.text for line in change.added], ["coffee"])

    def test_path_with_spaces(self) -> None:
        diff = (
            "diff --git a/docs/my guide.md b/docs/my guide.md\n"
            "new file mode 100644\n"
            "index 0000000..3b18e51\n"
            "--- /dev/null\n"
            "+++ b/docs/my guide.md\n"
            "@@ -0,0 +1 @@\n"
            "+hello\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "docs/my guide.md")
        self.assertEqual(change.status, "added")

    def test_crlf_content_is_normalized(self) -> None:
        diff = (
            "diff --git a/win.txt b/win.txt\n"
            "new file mode 100644\n"
            "index 0000000..1111111\n"
            "--- /dev/null\n"
            "+++ b/win.txt\n"
            "@@ -0,0 +1,2 @@\n"
            "+first\r\n"
            "+second\r\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual([line.text for line in change.added], ["first", "second"])

    def test_header_lookalike_lines_inside_hunk(self) -> None:
        diff = (
            "diff --git a/x.txt b/x.txt\n"
            "new file mode 100644\n"
            "index 0000000..1111111\n"
            "--- /dev/null\n"
            "+++ b/x.txt\n"
            "@@ -0,0 +1,3 @@\n"
            "+-- a header lookalike\n"
            "+++ b lookalike\n"
            "+plain\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual(change.path, "x.txt")
        self.assertEqual(
            [line.text for line in change.added],
            ["-- a header lookalike", "++ b lookalike", "plain"],
        )

    def test_multiple_files_in_one_diff(self) -> None:
        diff = (
            "diff --git a/a.txt b/a.txt\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/a.txt\n"
            "@@ -0,0 +1 @@\n"
            "+a\n"
            "diff --git a/b.txt b/b.txt\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/b.txt\n"
            "@@ -0,0 +1 @@\n"
            "+b\n"
        )
        changes = parse_unified_diff(diff)
        self.assertEqual([c.path for c in changes], ["a.txt", "b.txt"])
        self.assertEqual([c.added[0].text for c in changes], ["a", "b"])

    def test_no_newline_marker_is_ignored(self) -> None:
        diff = (
            "diff --git a/a.txt b/a.txt\n"
            "--- a/a.txt\n"
            "+++ b/a.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "\\ No newline at end of file\n"
            "+new\n"
            "\\ No newline at end of file\n"
        )
        [change] = parse_unified_diff(diff)
        self.assertEqual([line.text for line in change.removed], ["old"])
        self.assertEqual([line.text for line in change.added], ["new"])


if __name__ == "__main__":
    unittest.main()
