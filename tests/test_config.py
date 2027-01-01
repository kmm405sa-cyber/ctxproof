"""Tests for configuration loading and validation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ctxproof.config import Config, ConfigError, load_config, normalize_exclude


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxproof-config-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, text: str) -> None:
        (self.root / ".ctxproof.toml").write_text(text, encoding="utf-8", newline="\n")

    def test_missing_default_file_yields_defaults(self) -> None:
        self.assertEqual(load_config(self.root), Config())

    def test_explicit_missing_file_is_an_error(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(self.root, str(self.root / "nope.toml"))

    def test_empty_file_yields_defaults(self) -> None:
        self.write("")
        self.assertEqual(load_config(self.root), Config())

    def test_valid_values_are_loaded_and_normalized(self) -> None:
        self.write(
            "[ctxproof]\n"
            'ignore = ["sp001", "doc003"]\n'
            'exclude = ["./dist/", "vendor\\\\**", "*.min.js"]\n'
            "max_files = 5\n"
            "max_lines = 50\n"
        )
        config = load_config(self.root)
        self.assertEqual(config.ignore, ("SP001", "DOC003"))
        self.assertEqual(config.exclude, ("dist/*", "vendor/**", "*.min.js"))
        self.assertEqual(config.max_files, 5)
        self.assertEqual(config.max_lines, 50)

    def test_unknown_key_is_rejected(self) -> None:
        self.write("[ctxproof]\nmax_file = 3\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root)
        self.assertIn("max_file", str(ctx.exception))

    def test_unknown_rule_is_rejected(self) -> None:
        self.write('[ctxproof]\nignore = ["SP999"]\n')
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.root)
        self.assertIn("SP999", str(ctx.exception))

    def test_non_table_section_is_rejected(self) -> None:
        self.write("ctxproof = 5\n")
        with self.assertRaises(ConfigError):
            load_config(self.root)

    def test_invalid_toml_is_rejected(self) -> None:
        self.write("[ctxproof\nignore = []\n")
        with self.assertRaises(ConfigError):
            load_config(self.root)

    def test_bad_list_and_int_types_are_rejected(self) -> None:
        cases = [
            '[ctxproof]\nignore = "SP001"\n',
            '[ctxproof]\nexclude = [""]\n',
            '[ctxproof]\nmax_files = 0\n',
            '[ctxproof]\nmax_lines = -1\n',
            '[ctxproof]\nmax_files = true\n',
            '[ctxproof]\nmax_lines = "400"\n',
        ]
        for text in cases:
            with self.subTest(text=text):
                self.write(text)
                with self.assertRaises(ConfigError):
                    load_config(self.root)

    def test_normalize_exclude(self) -> None:
        self.assertEqual(normalize_exclude("./docs/"), "docs/*")
        self.assertEqual(normalize_exclude("vendor\\tmp\\"), "vendor/tmp/*")
        self.assertEqual(normalize_exclude("*.lock"), "*.lock")


if __name__ == "__main__":
    unittest.main()
