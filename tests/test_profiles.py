"""Tests for rule profiles and failure-threshold resolution."""

from __future__ import annotations

import unittest

from ctxproof.profiles import (
    FAIL_ON_CHOICES,
    ProfileError,
    effective_ignored_rules,
    get_profile,
    profile_names,
    resolve_fail_on,
    validate_fail_on,
)


class ProfileTests(unittest.TestCase):
    def test_known_profiles(self) -> None:
        self.assertEqual(profile_names(), ["default", "lightweight", "security", "strict"])
        self.assertEqual(get_profile("default").ignore_rules, ())
        self.assertEqual(get_profile("strict").fail_on, "warning")
        security = get_profile("security")
        self.assertEqual(security.fail_on, None)
        # Security profile keeps security/test-integrity rules and drops docs noise.
        self.assertNotIn("SP001", security.ignore_rules)
        self.assertNotIn("SEC001", security.ignore_rules)
        self.assertNotIn("AST001", security.ignore_rules)
        self.assertIn("DOC003", security.ignore_rules)
        lightweight = get_profile("lightweight")
        self.assertNotIn("SP001", lightweight.ignore_rules)
        self.assertIn("DOC002", lightweight.ignore_rules)

    def test_unknown_profile_is_an_error(self) -> None:
        with self.assertRaises(ProfileError) as ctx:
            get_profile("paranoid")
        self.assertIn("unknown profile", str(ctx.exception))

    def test_effective_ignored_rules_union_is_sorted(self) -> None:
        combined = effective_ignored_rules(("QLT003", "DOC003"), "security")
        self.assertEqual(list(combined), sorted(set(combined)))
        self.assertIn("QLT003", combined)
        self.assertIn("DOC003", combined)

    def test_validate_fail_on(self) -> None:
        self.assertEqual(validate_fail_on("warning"), "warning")
        self.assertEqual(FAIL_ON_CHOICES, ("error", "warning", "info", "never"))
        with self.assertRaises(ProfileError):
            validate_fail_on("fatal")
        with self.assertRaises(ProfileError):
            validate_fail_on("never", allow_never=False)

    def test_resolve_fail_on_precedence(self) -> None:
        self.assertEqual(resolve_fail_on("info", "warning", "strict"), "info")
        self.assertEqual(resolve_fail_on(None, "warning", "strict"), "warning")
        self.assertEqual(resolve_fail_on(None, None, "strict"), "warning")
        self.assertEqual(resolve_fail_on(None, None, "default"), "error")
        self.assertEqual(resolve_fail_on("never", "warning", "strict"), "never")


if __name__ == "__main__":
    unittest.main()
