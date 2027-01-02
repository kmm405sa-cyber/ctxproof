"""Tests for native PyInstaller binary packaging, checksums, CI workflow, and docs."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctxproof import __version__
from ctxproof.catalog import RULES
from ctxproof.mdlinks import clean_target, iter_links, resolve_relative

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_binary.py"
ENTRYPOINT = REPO_ROOT / "packaging" / "pyinstaller_entry.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-binaries.yml"
DOCS_FILE = REPO_ROOT / "docs" / "NATIVE_BINARIES.md"


def _load_build_module():
    spec = importlib.util.spec_from_file_location("ctxproof_build_binary", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PyInstallerEntrypointTests(unittest.TestCase):
    def test_entrypoint_compiles_and_executes_version(self) -> None:
        self.assertTrue(ENTRYPOINT.is_file())
        source = ENTRYPOINT.read_text(encoding="utf-8")
        compile(source, str(ENTRYPOINT), "exec")
        self.assertIn("from ctxproof.cli import main", source)
        self.assertIn("freeze_support()", source)

        proc = subprocess.run(
            [sys.executable, str(ENTRYPOINT), "--version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"ctxproof {__version__}", proc.stdout)


class BuildBinaryScriptTests(unittest.TestCase):
    def test_command_builder_and_platform_binary_names(self) -> None:
        mod = _load_build_module()
        self.assertEqual(mod.platform_binary_name("ctxproof", platform_name="win32"), "ctxproof.exe")
        self.assertEqual(mod.platform_binary_name("ctxproof", platform_name="linux"), "ctxproof")
        self.assertEqual(mod.platform_binary_name("ctxproof", platform_name="darwin"), "ctxproof")

        cmd = mod.build_pyinstaller_command(
            python_executable="/usr/bin/python3",
            entrypoint=ENTRYPOINT,
            name="ctxproof",
            dist_dir=Path("/tmp/dist-binary"),
            work_dir=Path("/tmp/work"),
            spec_dir=Path("/tmp/spec"),
            repo_root=REPO_ROOT,
        )
        self.assertIn("--onefile", cmd)
        self.assertIn("--collect-submodules", cmd)
        self.assertIn("ctxproof", cmd)
        self.assertIn("--name", cmd)
        self.assertIn("--distpath", cmd)
        self.assertEqual(cmd[-1], str(ENTRYPOINT))

    def test_dry_run_cli_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp) / "dist-binary"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--dry-run",
                    "--smoke-test",
                    "--distpath",
                    str(dist_dir),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["dry_run"])
            self.assertTrue(payload["smoke_test_planned"])
            self.assertEqual(payload["version"], __version__)
            self.assertIn("--onefile", payload["command"])
            self.assertIn("--collect-submodules", payload["command"])
            self.assertFalse(dist_dir.exists())

    def test_sha256sums_generation_and_tamper_detection(self) -> None:
        mod = _load_build_module()
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            artifact = dist_dir / mod.platform_binary_name("ctxproof")
            artifact.write_bytes(b"binary-content-v1")
            sums_path = mod.write_sha256sums(dist_dir, [artifact])
            self.assertTrue(sums_path.is_file())
            self.assertTrue(mod.verify_sha256sums(sums_path))
            line = sums_path.read_text(encoding="utf-8").strip()
            self.assertIn(f"  {artifact.name}", line)

            artifact.write_bytes(b"tampered-content")
            self.assertFalse(mod.verify_sha256sums(sums_path))

    def test_mocked_build_and_smoke_test_flow(self) -> None:
        mod = _load_build_module()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = tmp_path / "dist-binary"
            work_dir = tmp_path / "work"
            spec_dir = tmp_path / "spec"
            expected_bin = dist_dir / mod.platform_binary_name("ctxproof")

            def fake_run(cmd, **kwargs):
                if "-m" in cmd and "PyInstaller" in cmd:
                    expected_bin.parent.mkdir(parents=True, exist_ok=True)
                    expected_bin.write_bytes(b"fake-binary")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=f"ctxproof {__version__}\n", stderr="")
                if cmd[-2:] == ["rules", "--json"]:
                    rules_payload = [{"id": rid} for rid in RULES]
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(rules_payload), stderr="")
                if cmd[-2:] == ["doctor", "--json"]:
                    doctor_payload = {"tool": "ctxproof", "version": __version__}
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(doctor_payload), stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

            with mock.patch.object(mod, "_pyinstaller_available", return_value=True), mock.patch.object(
                mod.subprocess, "run", side_effect=fake_run
            ), contextlib.redirect_stdout(io.StringIO()):
                rc = mod.main(
                    [
                        "--distpath",
                        str(dist_dir),
                        "--workpath",
                        str(work_dir),
                        "--specpath",
                        str(spec_dir),
                        "--smoke-test",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(expected_bin.is_file())
            self.assertTrue(mod.verify_sha256sums(dist_dir / "SHA256SUMS"))


class ReleaseBinariesWorkflowAndDocsTests(unittest.TestCase):
    def test_workflow_targets_platforms_least_privilege_and_pinned_shas(self) -> None:
        self.assertTrue(WORKFLOW.is_file())
        text = WORKFLOW.read_text(encoding="utf-8")
        for needle in (
            "ubuntu-latest",
            "macos-latest",
            "windows-latest",
            "permissions: {}",
            "contents: read",
            "scripts/build_binary.py",
            "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
            "actions/upload-artifact@b4b15b8c7c6ac21ea28fcf653e2d539fd6754475",
        ):
            self.assertIn(needle, text)
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("uses:") or stripped.startswith("- uses:"):
                action_ref = stripped.split("uses:", 1)[1].strip().split()[0]
                self.assertIn("@", action_ref)
                sha = action_ref.split("@", 1)[1]
                self.assertEqual(len(sha), 40, f"Action must be pinned to 40-char SHA: {stripped}")

    def test_docs_links_and_content_are_valid(self) -> None:
        self.assertTrue(DOCS_FILE.is_file())
        text = DOCS_FILE.read_text(encoding="utf-8")
        self.assertIn("PyInstaller", text)
        self.assertIn("SHA256SUMS", text)
        self.assertIn("../README.md", text)
        self.assertIn("../scripts/build_binary.py", text)

        rel_doc = DOCS_FILE.relative_to(REPO_ROOT).as_posix()
        for line, raw in iter_links(text):
            target = clean_target(raw)
            if target is None:
                continue
            resolved = resolve_relative(rel_doc, target)
            self.assertIsNotNone(resolved, f"{rel_doc}:{line} link escapes repo: {raw}")
            assert resolved is not None
            if resolved:
                self.assertTrue(
                    (REPO_ROOT / resolved).exists(),
                    f"{rel_doc}:{line} missing target: {raw} -> {resolved}",
                )


if __name__ == "__main__":
    unittest.main()
