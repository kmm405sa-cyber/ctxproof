"""Tests for terminal/markup-safe text normalization."""

from __future__ import annotations

import unittest

from ctxproof.textsafe import clean_inline, has_unsafe_characters


class CleanInlineTests(unittest.TestCase):
    def test_strips_ansi_escape_and_control_characters(self) -> None:
        self.assertEqual(clean_inline("\x1b[31mred\x1b[0m"), "[31mred[0m")
        self.assertEqual(clean_inline("a\x07b\x00c\x7fd"), "abcd")

    def test_removes_bidi_and_zero_width_format_characters(self) -> None:
        self.assertEqual(clean_inline("safe\u202ereversed"), "safereversed")
        self.assertEqual(clean_inline("zero\u200bwidth\ufeff"), "zerowidth")

    def test_collapses_line_breaks_tabs_and_unicode_separators(self) -> None:
        self.assertEqual(clean_inline("line1\nline2\r\nline3\tend"), "line1 line2 line3 end")
        self.assertEqual(clean_inline("a\u2028b\u2029c"), "a b c")

    def test_trims_surrounding_whitespace_and_handles_non_strings(self) -> None:
        self.assertEqual(clean_inline("  padded \n"), "padded")
        self.assertEqual(clean_inline(None), "")
        self.assertEqual(clean_inline(42), "42")

    def test_keeps_ordinary_unicode_and_punctuation(self) -> None:
        text = "src/ünicode-file.py \u00b7 caf\u00e9 \u2014 \"quoted\""
        self.assertEqual(clean_inline(text), text)

    def test_has_unsafe_characters(self) -> None:
        self.assertFalse(has_unsafe_characters("plain/path.py"))
        self.assertFalse(has_unsafe_characters(None))
        self.assertTrue(has_unsafe_characters("bad\npath"))
        self.assertTrue(has_unsafe_characters("esc\x1b[0m"))
        self.assertTrue(has_unsafe_characters(" bidi\u202e"))
        self.assertTrue(has_unsafe_characters(" padded "))


if __name__ == "__main__":
    unittest.main()
