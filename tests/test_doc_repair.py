"""Tests for automatic documentation repair (ctxproof.doc_repair)."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from ctxproof.config import Config
from ctxproof.doc_repair import (
    DocManualItem,
    DocRepairEdit,
    DocRepairError,
    DocRepairResult,
    apply_doc_repairs,
    plan_doc_repairs,
    render_doc_repair,
)
from ctxproof.gitio import collect_changes
from ctxproof.model import ChangeSet, FileChange, Line
from tests.helpers import GitRepo, by_rule


class DocRepairLinkTests(unittest.TestCase):
    def test_plan_and_dry_run_are_strictly_read_only(self) -> None:
        with GitRepo() as repo:
            repo.git("mv", "docs/guide.md", "docs/manual.md")
            readme_path = repo.root / "README.md"
            before_bytes = readme_path.read_bytes()

            changes = collect_changes(repo.root)
            plan = plan_doc_repairs(repo.root, changes)

            self.assertFalse(plan.applied)
            self.assertEqual(plan.files_modified, ())
            self.assertEqual(len(plan.edits), 1)
            self.assertEqual(plan.manual_review, ())
            self.assertEqual(plan.post_check_broken_links, 0)
            self.assertIn("-See the [guide](docs/guide.md).", plan.patch)
            self.assertIn("+See the [guide](docs/manual.md).", plan.patch)
            self.assertEqual(readme_path.read_bytes(), before_bytes)

            dry = apply_doc_repairs(repo.root, plan)
            self.assertFalse(dry.applied)
            self.assertEqual(dry.files_modified, ())
            self.assertEqual(dry.patch, plan.patch)
            self.assertEqual(readme_path.read_bytes(), before_bytes)

    def test_repairs_renamed_target_preserving_anchor_and_query(self) -> None:
        initial = {
            "README.md": (
                "# Repo\n\n"
                "See [install](docs/guide.md#install?plain=1) and [ref][g].\n\n"
                "[g]: docs/guide.md#top\n"
            ),
            "docs/guide.md": "# Guide\n",
            "docs/sub/page.md": "Back to [guide](../guide.md#notes).\n",
        }
        with GitRepo(initial, readme=False) as repo:
            (repo.root / "guides").mkdir(parents=True, exist_ok=True)
            repo.git("mv", "docs/guide.md", "guides/manual.md")
            changes = collect_changes(repo.root)
            plan = plan_doc_repairs(repo.root, changes)

            self.assertEqual(len(plan.edits), 3)
            self.assertTrue(all(e.kind == "broken_link" for e in plan.edits))
            self.assertTrue(all(e.confidence == "high" for e in plan.edits))

            applied = apply_doc_repairs(repo.root, plan, apply=True)
            self.assertTrue(applied.applied)
            self.assertEqual(applied.files_modified, ("README.md", "docs/sub/page.md"))
            self.assertEqual(applied.post_check_broken_links, 0)

            readme_text = (repo.root / "README.md").read_text(encoding="utf-8")
            self.assertIn("[install](guides/manual.md#install?plain=1)", readme_text)
            self.assertIn("[g]: guides/manual.md#top", readme_text)

            sub_text = (repo.root / "docs/sub/page.md").read_text(encoding="utf-8")
            self.assertIn("[guide](../../guides/manual.md#notes)", sub_text)

            report = repo.scan()
            self.assertEqual(by_rule(report, "DOC001"), [])
            self.assertEqual(by_rule(report, "DOC005"), [])

    def test_repairs_unique_basename_match_and_ignores_historical_and_excluded(self) -> None:
        initial = {
            ".ctxproof.toml": '[ctxproof]\nexclude = ["vendor/*"]\n',
            "README.md": "See [spec](old/spec.md) and [image](old/logo.png).\n",
            "reference/spec.md": "# Spec\n",
            "assets/logo.png": "PNG",
            "CHANGELOG.md": "# Changelog\n\nSee [old](missing/gone.md) and [s](other/spec.md).\n",
            "vendor/spec.md": "# Vendor Spec\n",
            "vendor/broken.md": "[broken](does/not/exist.md)\n",
        }
        cfg = Config(exclude=("vendor/*",))
        with GitRepo(initial, readme=False) as repo:
            changes = collect_changes(repo.root)
            plan = plan_doc_repairs(repo.root, changes, config=cfg)

            self.assertEqual(len(plan.edits), 2)
            self.assertEqual(plan.manual_review, ())
            self.assertEqual(plan.post_check_broken_links, 0)

            applied = apply_doc_repairs(repo.root, plan, apply=True)
            self.assertTrue(applied.applied)
            self.assertEqual(applied.post_check_broken_links, 0)
            readme_text = (repo.root / "README.md").read_text(encoding="utf-8")
            self.assertEqual(
                readme_text,
                "See [spec](reference/spec.md) and [image](assets/logo.png).\n",
            )
            # Historical and excluded files remain untouched.
            self.assertIn("missing/gone.md", (repo.root / "CHANGELOG.md").read_text(encoding="utf-8"))
            self.assertIn("does/not/exist.md", (repo.root / "vendor/broken.md").read_text(encoding="utf-8"))

    def test_repairs_multiple_links_same_line_and_label_matching_path(self) -> None:
        initial = {
            "README.md": (
                "Compare [docs/a.md](docs/a.md) with `[docs/a.md](docs/a.md)` and [b](docs/b.md).\n"
            ),
            "docs/a.md": "# A\n",
            "docs/b.md": "# B\n",
        }
        with GitRepo(initial, readme=False) as repo:
            repo.git("mv", "docs/a.md", "docs/alpha.md")
            repo.git("mv", "docs/b.md", "docs/beta.md")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            applied = apply_doc_repairs(repo.root, plan, apply=True)

            self.assertEqual(applied.post_check_broken_links, 0)
            self.assertEqual(
                (repo.root / "README.md").read_text(encoding="utf-8"),
                "Compare [docs/a.md](docs/alpha.md) with `[docs/a.md](docs/a.md)` and [b](docs/beta.md).\n",
            )

    def test_repairs_links_with_spaces_and_angle_brackets(self) -> None:
        initial = {
            "README.md": (
                "Open [one](<docs/my guide.md#s1>) and [two](docs/my%20guide.md#s2).\n"
            ),
            "docs/my guide.md": "# My Guide\n",
        }
        with GitRepo(initial, readme=False) as repo:
            repo.git("mv", "docs/my guide.md", "docs/user guide.md")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            applied = apply_doc_repairs(repo.root, plan, apply=True)

            self.assertEqual(applied.post_check_broken_links, 0)
            self.assertEqual(
                (repo.root / "README.md").read_text(encoding="utf-8"),
                "Open [one](<docs/user guide.md#s1>) and [two](docs/user%20guide.md#s2).\n",
            )

    def test_repairs_case_mismatch_path_without_guessing_unrelated_files(self) -> None:
        initial = {
            "README.md": "See [extra](docs/extra.md).\n",
            "Docs/Extra.md": "# Extra\n",
        }
        with GitRepo(initial, readme=False) as repo:
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            self.assertEqual(len(plan.edits), 1)
            self.assertEqual(plan.edits[0].new_text, "[extra](Docs/Extra.md)")
            applied = apply_doc_repairs(repo.root, plan, apply=True)
            self.assertEqual(applied.post_check_broken_links, 0)
            self.assertEqual(by_rule(repo.scan(), "DOC001"), [])

    def test_ignores_fences_inline_code_and_external_links(self) -> None:
        initial = {
            "README.md": (
                "# Repo\n\n"
                "[web](https://example.com) [top](#top) [abs](/root.md)\n"
                "Inline `[broken](nope.md)`.\n"
                "```markdown\n"
                "[fenced](docs/guide.md)\n"
                "```\n"
                "~~~\n"
                "[tilde](docs/guide.md)\n"
                "~~~\n"
            ),
            "docs/guide.md": "# Guide\n",
        }
        with GitRepo(initial, readme=False) as repo:
            repo.git("mv", "docs/guide.md", "docs/manual.md")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            self.assertEqual(plan.edits, ())
            self.assertEqual(plan.manual_review, ())
            self.assertEqual(plan.post_check_broken_links, 0)

    def test_manual_review_for_deleted_ambiguous_and_escaping_links(self) -> None:
        initial = {
            "README.md": (
                "# Repo\n\n"
                "[deleted](docs/deleted.md)\n"
                "[ambiguous](old/topic.md)\n"
                "[escape](../outside.md)\n"
                "[dir](missing_dir/)\n"
            ),
            "docs/deleted.md": "# Deleted\n",
            "a/topic.md": "# Topic A\n",
            "b/topic.md": "# Topic B\n",
        }
        with GitRepo(initial, readme=False) as repo:
            repo.remove("docs/deleted.md")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))

            self.assertEqual(plan.edits, ())
            self.assertEqual(len(plan.manual_review), 4)
            self.assertEqual(plan.post_check_broken_links, 4)
            targets = {item.target for item in plan.manual_review}
            self.assertEqual(
                targets,
                {"docs/deleted.md", "old/topic.md", "../outside.md", "missing_dir/"},
            )


class DocRepairSymbolAndFlagTests(unittest.TestCase):
    def test_repairs_backticked_symbol_on_1_to_1_rename(self) -> None:
        initial = {
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n",
            "docs/api.md": (
                "# API\n\n"
                "Call `calculate_total` to sum items.\n"
                "Also keep ``calculate_total`` double-backticked untouched.\n"
            ),
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def compute_total(items):\n    return sum(items)\n")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))

            self.assertEqual(len(plan.edits), 1)
            edit = plan.edits[0]
            self.assertEqual(edit.file, "docs/api.md")
            self.assertEqual(edit.line, 3)
            self.assertEqual(edit.kind, "renamed_symbol")
            self.assertEqual(edit.old_text, "`calculate_total`")
            self.assertEqual(edit.new_text, "`compute_total`")
            self.assertEqual(edit.confidence, "medium")

            applied = apply_doc_repairs(repo.root, plan, apply=True)
            self.assertTrue(applied.applied)
            api_text = (repo.root / "docs/api.md").read_text(encoding="utf-8")
            self.assertIn("Call `compute_total` to sum items.", api_text)
            self.assertIn("``calculate_total``", api_text)

    def test_repairs_renamed_symbol_inside_link_text_when_file_also_renamed(self) -> None:
        body_tail = (
            "    total = 0\n"
            "    for item in items:\n"
            "        total += item\n"
            "    return total\n"
        )
        initial = {
            "src/old_calc.py": f'"""Calculation helpers."""\n\ndef calculate_total(items):\n{body_tail}',
            "docs/api.md": "See [`calculate_total`](../src/old_calc.py).\n",
        }
        with GitRepo(initial) as repo:
            repo.git("mv", "src/old_calc.py", "src/new_calc.py")
            repo.write(
                "src/new_calc.py",
                f'"""Calculation helpers."""\n\ndef compute_total(items):\n{body_tail}',
            )
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            self.assertEqual(len(plan.edits), 2)

            applied = apply_doc_repairs(repo.root, plan, apply=True)
            self.assertEqual(applied.post_check_broken_links, 0)
            self.assertEqual(
                (repo.root / "docs/api.md").read_text(encoding="utf-8"),
                "See [`compute_total`](../src/new_calc.py).\n",
            )
            report = repo.scan()
            self.assertEqual(by_rule(report, "DOC001"), [])
            self.assertEqual(by_rule(report, "DOC002"), [])
            self.assertEqual(by_rule(report, "DOC005"), [])

    def test_skips_trivial_short_names_non_1_to_1_and_still_defined_symbols(self) -> None:
        initial = {
            "src/short.py": "def run(x):\n    return x\n",
            "src/multi.py": (
                "def first_alpha():\n    return 1\n\n"
                "def second_beta():\n    return 2\n"
            ),
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n",
            "src/calc_v2.py": "def calculate_total(items):\n    return sum(items)\n",
            "docs/api.md": (
                "Use `run`, `first_alpha`, `second_beta`, and `calculate_total`.\n"
            ),
        }
        with GitRepo(initial) as repo:
            repo.write("src/short.py", "def walk(x):\n    return x\n")
            repo.write(
                "src/multi.py",
                "def renamed_alpha():\n    return 1\n\n"
                "def renamed_beta():\n    return 2\n",
            )
            repo.write("src/calc.py", "def helper_only():\n    return 0\n")

            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            self.assertEqual(plan.edits, ())
            manual_targets = {item.target for item in plan.manual_review}
            self.assertEqual(manual_targets, {"first_alpha", "second_beta"})

    def test_prose_mention_of_renamed_symbol_and_removed_flag_go_to_manual_review(self) -> None:
        initial = {
            "src/calc.py": "def calculate_total(items):\n    return sum(items)\n",
            "src/cli.py": "parser.add_argument('--verbose', action='store_true')\n",
            "docs/api.md": "# API\n\nCall calculate_total directly.\nUse `--verbose` for logs.\n",
        }
        with GitRepo(initial) as repo:
            repo.write("src/calc.py", "def compute_total(items):\n    return sum(items)\n")
            repo.write("src/cli.py", "parser.add_argument('--quiet', action='store_true')\n")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))

            self.assertEqual(plan.edits, ())
            self.assertEqual(len(plan.manual_review), 2)
            by_target = {item.target: item for item in plan.manual_review}
            self.assertEqual(by_target["calculate_total"].kind, "renamed_symbol")
            self.assertEqual(by_target["--verbose"].kind, "removed_flag")


class DocRepairSecurityAndFormattingTests(unittest.TestCase):
    def test_apply_preserves_crlf_and_lf_line_endings(self) -> None:
        with GitRepo(readme=False) as repo:
            repo.write_bytes(
                "docs/crlf.md",
                b"# CRLF\r\n\r\nSee [guide](guide.md).\r\n",
            )
            repo.write_bytes(
                "docs/lf.md",
                b"# LF\n\nSee [guide](guide.md).\n",
            )
            repo.write("docs/guide.md", "# Guide\n")
            repo.commit(message="add docs")

            repo.git("mv", "docs/guide.md", "docs/manual.md")
            plan = plan_doc_repairs(repo.root, collect_changes(repo.root))
            applied = apply_doc_repairs(repo.root, plan, apply=True)

            self.assertTrue(applied.applied)
            self.assertEqual(
                (repo.root / "docs/crlf.md").read_bytes(),
                b"# CRLF\r\n\r\nSee [guide](manual.md).\r\n",
            )
            self.assertEqual(
                (repo.root / "docs/lf.md").read_bytes(),
                b"# LF\n\nSee [guide](manual.md).\n",
            )

    def test_apply_rejects_traversal_non_doc_missing_and_symlinks_without_writing(self) -> None:
        with GitRepo({"src/app.py": "x = 1\n", "docs/real.md": "# Real\n"}) as repo:
            before_readme = (repo.root / "README.md").read_bytes()
            valid_edit = DocRepairEdit(
                file="README.md",
                line=3,
                kind="broken_link",
                old_text="[guide](docs/guide.md)",
                new_text="[guide](docs/real.md)",
                reason="test",
                confidence="high",
            )
            bad_targets = [
                "../outside.md",
                "docs/../../outside.md",
                "/etc/passwd.md",
                "src/app.py",
                "docs/missing.md",
            ]
            for bad in bad_targets:
                with self.subTest(bad=bad):
                    res = DocRepairResult(
                        applied=False,
                        edits=(
                            valid_edit,
                            DocRepairEdit(
                                file=bad,
                                line=1,
                                kind="broken_link",
                                old_text="a",
                                new_text="b",
                                reason="bad",
                                confidence="high",
                            ),
                        ),
                        manual_review=(),
                        files_modified=(),
                        patch="",
                        post_check_broken_links=0,
                    )
                    with self.assertRaises(DocRepairError):
                        apply_doc_repairs(repo.root, res, apply=True)
                    # Atomic pre-validation: valid_edit must NOT have been written either.
                    self.assertEqual((repo.root / "README.md").read_bytes(), before_readme)

            # Symlink target check (even when pointing inside repo)
            link_path = repo.root / "docs/alias.md"
            try:
                os.symlink(repo.root / "docs/real.md", link_path)
            except (OSError, NotImplementedError):
                raise unittest.SkipTest("symlink creation is not permitted on this platform")
            symlink_res = DocRepairResult(
                applied=False,
                edits=(
                    DocRepairEdit(
                        file="docs/alias.md",
                        line=1,
                        kind="broken_link",
                        old_text="# Real",
                        new_text="# Updated",
                        reason="symlink",
                        confidence="high",
                    ),
                ),
                manual_review=(),
                files_modified=(),
                patch="",
                post_check_broken_links=0,
            )
            with self.assertRaises(DocRepairError):
                apply_doc_repairs(repo.root, symlink_res, apply=True)

    def test_apply_dry_run_on_manually_constructed_result_and_stale_line(self) -> None:
        with GitRepo() as repo:
            repo.git("mv", "docs/guide.md", "docs/manual.md")
            before_bytes = (repo.root / "README.md").read_bytes()
            preview_res = DocRepairResult(
                applied=False,
                edits=(
                    DocRepairEdit(
                        file="README.md",
                        line=3,
                        kind="broken_link",
                        old_text="[guide](docs/guide.md)",
                        new_text="[guide](docs/manual.md)",
                        reason="manual preview",
                        confidence="high",
                    ),
                ),
                manual_review=(),
                files_modified=(),
                patch="",
                post_check_broken_links=1,
            )
            dry = apply_doc_repairs(repo.root, preview_res, apply=False)
            self.assertFalse(dry.applied)
            self.assertEqual(dry.files_modified, ())
            self.assertIn("+See the [guide](docs/manual.md).", dry.patch)
            self.assertEqual(dry.post_check_broken_links, 0)
            self.assertEqual((repo.root / "README.md").read_bytes(), before_bytes)

            manual_res = DocRepairResult(
                applied=False,
                edits=(
                    DocRepairEdit(
                        file="README.md",
                        line=3,
                        kind="broken_link",
                        old_text="docs/guide.md",
                        new_text="docs/guide.md",
                        reason="no-op",
                        confidence="high",
                    ),
                    DocRepairEdit(
                        file="README.md",
                        line=99,
                        kind="broken_link",
                        old_text="missing",
                        new_text="other",
                        reason="stale",
                        confidence="high",
                    ),
                ),
                manual_review=(),
                files_modified=(),
                patch="",
                post_check_broken_links=0,
            )
            applied = apply_doc_repairs(repo.root, manual_res, apply=True)
            self.assertTrue(applied.applied)
            self.assertEqual(applied.files_modified, ())
            self.assertEqual(applied.patch, "")
            self.assertEqual(len(applied.manual_review), 2)

    def test_render_doc_repair_formats_and_to_dict(self) -> None:
        edit = DocRepairEdit(
            file="README.md",
            line=3,
            kind="broken_link",
            old_text="[guide](docs/guide.md)",
            new_text="[guide](docs/manual.md)",
            reason="renamed",
            confidence="high",
        )
        manual = DocManualItem(
            file="docs/api.md",
            line=10,
            kind="removed_flag",
            target="--verbose",
            reason="removed from CLI",
        )
        res = DocRepairResult(
            applied=False,
            edits=(edit,),
            manual_review=(manual,),
            files_modified=(),
            patch="--- a/README.md\n+++ b/README.md\n@@ -3 +3 @@\n-[guide](docs/guide.md)\n+[guide](docs/manual.md)\n",
            post_check_broken_links=0,
        )

        as_dict = res.to_dict()
        self.assertEqual(as_dict["applied"], False)
        self.assertEqual(len(as_dict["edits"]), 1)  # type: ignore[arg-type]
        self.assertEqual(len(as_dict["manual_review"]), 1)  # type: ignore[arg-type]
        self.assertEqual(as_dict["files_modified"], [])

        text_out = render_doc_repair(res, "text")
        self.assertIn("ctxproof doc-repair (dry-run)", text_out)
        self.assertIn("README.md:3", text_out)
        self.assertIn("docs/api.md:10", text_out)

        diff_out = render_doc_repair(res, "diff")
        self.assertEqual(diff_out, res.patch)

        json_out = render_doc_repair(res, "json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed, as_dict)

        md_out = render_doc_repair(res, "markdown")
        self.assertIn("# ctxproof doc-repair", md_out)
        self.assertIn("```diff", md_out)
        self.assertIn("--verbose", md_out)

        with self.assertRaises(ValueError):
            render_doc_repair(res, "xml")


if __name__ == "__main__":
    unittest.main()
