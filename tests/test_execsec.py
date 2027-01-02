"""Tests for centralized subprocess execution security and sandbox capabilities."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from ctxproof import execsec
from ctxproof.execsec import (
    _JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    _JOB_OBJECT_LIMIT_JOB_MEMORY,
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    _JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    ExecutionPolicy,
    ExecutionSecurityError,
    _assign_windows_job,
    _create_windows_job,
    _make_posix_preexec,
    _wrap_command,
    build_sanitized_env,
    detect_sandbox_backends,
    execute_command,
    redact_secrets,
    sanitize_single_line,
    secret_values_from_env,
    select_backend,
    validate_command,
)


class ExecutionSecurityTests(unittest.TestCase):
    def test_env_allowlist_strips_secrets_and_unknown_vars(self) -> None:
        fake_env = {
            "PATH": "/usr/bin",
            "GITHUB_" + "TOKEN": "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE",
            "AWS_" + "SECRET_ACCESS_KEY": "super-" + "secret-value-1234",
            "CUSTOM_LEAK": "should-not-propagate",
        }
        with tempfile.TemporaryDirectory() as tmp:
            clean = build_sanitized_env(
                base_env=fake_env,
                temp_dir=Path(tmp),
                extra={"SAFE_FLAG": "1", "EXTRA_TOKEN": "nope"},
            )
            self.assertEqual(clean.get("PATH"), "/usr/bin")
            self.assertEqual(clean.get("SAFE_FLAG"), "1")
            self.assertNotIn("EXTRA_TOKEN", clean)
            self.assertNotIn("GITHUB_TOKEN", clean)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
            self.assertNotIn("CUSTOM_LEAK", clean)
            self.assertEqual(clean["TMPDIR"], tmp)
            if os.name == "nt":
                self.assertEqual(clean.get("USERPROFILE"), tmp)
            secrets = secret_values_from_env(fake_env)
            self.assertEqual(len(secrets), 2)

    def test_redact_secrets_masks_tokens_urls_and_private_keys(self) -> None:
        gh_tok = "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE7uG"
        aws_id = "AKIA" + "XKQ2M7Z4R3T6W5YB"
        pem = "-----BEGIN " + "PRIVATE KEY-----\nABCDEF\n-----END " + "PRIVATE KEY-----"
        db_uri = "https://" + "user:Pass" + "1234@db.local/app"
        raw = f"tok={gh_tok} aws={aws_id} {db_uri}\n{pem}\nmy-env-secret-value"
        masked = redact_secrets(raw, extra_secrets=["my-env-secret-value"])
        self.assertNotIn(gh_tok, masked)
        self.assertNotIn(aws_id, masked)
        self.assertNotIn("Pass1234", masked)
        self.assertNotIn("ABCDEF", masked)
        self.assertNotIn("my-env-secret-value", masked)
        self.assertIn("[REDACTED]", masked)
        self.assertIn("[REDACTED_PRIVATE_KEY]", masked)
        self.assertEqual(sanitize_single_line("a\nb\x1b[31m"), "a b")

    def test_sandbox_selection_fails_closed_when_isolated_unavailable(self) -> None:
        backends = detect_sandbox_backends()
        self.assertIn("restricted-direct", backends)
        self.assertFalse(backends["restricted-direct"].isolated)
        self.assertEqual(backends["restricted-direct"].isolation_level, "restricted-direct")

        with mock.patch("ctxproof.execsec.shutil.which", return_value=None):
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, require_sandbox=True))
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="bwrap"))
            with self.assertRaises(ExecutionSecurityError):
                select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="unknown-sb"))

        with mock.patch("ctxproof.execsec.sys.platform", "linux"), mock.patch(
            "ctxproof.execsec.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b == "bwrap" else None
        ):
            chosen = select_backend(ExecutionPolicy(allow_execution=True, require_sandbox=True))
            self.assertEqual(chosen.name, "bwrap")
            self.assertTrue(chosen.isolated)
            self.assertTrue(chosen.network_restricted)

    def test_command_validation_blocks_traversal_and_unlisted_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ExecutionSecurityError):
                validate_command([], root, ExecutionPolicy(allow_execution=True))
            with self.assertRaises(ExecutionSecurityError):
                validate_command(["python", "bad\x00arg"], root, ExecutionPolicy(allow_execution=True))
            outside = os.path.join("..", "evil.sh")
            with self.assertRaises(ExecutionSecurityError):
                validate_command([outside], root, ExecutionPolicy(allow_execution=True))
            allow_pol = ExecutionPolicy(
                allow_execution=True,
                allowed_command_prefixes=((sys.executable, "-m", "unittest"),),
            )
            with self.assertRaises(ExecutionSecurityError):
                validate_command([sys.executable, "-c", "print(1)"], root, allow_pol)
            ok = validate_command([sys.executable, "-m", "unittest", "-q"], root, allow_pol)
            self.assertEqual(ok[0], sys.executable)

    def test_execute_command_disabled_by_default_redacts_caps_and_kills_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ExecutionSecurityError):
                execute_command([sys.executable, "-c", "print(1)"], root, ExecutionPolicy())

            runtime_tok = "SECRET_RUNTIME_" + "TOKEN_987654"
            pol = ExecutionPolicy(allow_execution=True, max_output_bytes=1024, timeout_seconds=10)
            with mock.patch.dict(os.environ, {"MY_APP_SECRET": runtime_tok}):
                res = execute_command(
                    [
                        sys.executable,
                        "-c",
                        "import os, sys; print('env=' + str(os.environ.get('MY_APP_SECRET'))); "
                        f"print('leaked=' + '{runtime_tok}'); "
                        "print('noise=' + ('A' * 3000))",
                    ],
                    root,
                    pol,
                )
            self.assertTrue(res.executed)
            self.assertEqual(res.exit_code, 0)
            self.assertFalse(res.timed_out)
            self.assertTrue(res.truncated)
            self.assertTrue(res.env_allowlisted)
            self.assertEqual(len(res.output_sha256), 64)
            self.assertIn("env=None", res.stdout)
            self.assertNotIn(runtime_tok, res.stdout)
            self.assertGreater(res.stdout_bytes, 3000)

            timeout_pol = ExecutionPolicy(allow_execution=True, timeout_seconds=1)
            timed = execute_command(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                root,
                timeout_pol,
            )
            self.assertTrue(timed.timed_out)
            self.assertIsNone(timed.exit_code)

    def test_execution_policy_defaults_and_resource_bound_validation(self) -> None:
        legacy_pos = ExecutionPolicy(True, False, "auto", 30, 4096)
        self.assertTrue(legacy_pos.allow_execution)
        self.assertEqual(legacy_pos.timeout_seconds, 30)
        self.assertFalse(legacy_pos.allow_unsafe)
        self.assertIsNone(legacy_pos.max_memory_mb)
        self.assertIsNone(legacy_pos.max_cpu_seconds)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_mem in (0, -10, True):
                with self.assertRaises(ExecutionSecurityError):
                    execute_command(
                        [sys.executable, "-c", "print(1)"],
                        root,
                        ExecutionPolicy(allow_execution=True, max_memory_mb=bad_mem),  # type: ignore[arg-type]
                    )
            for bad_cpu in (0, -1, False):
                with self.assertRaises(ExecutionSecurityError):
                    execute_command(
                        [sys.executable, "-c", "print(1)"],
                        root,
                        ExecutionPolicy(allow_execution=True, max_cpu_seconds=bad_cpu),  # type: ignore[arg-type]
                    )

    def test_detect_sandbox_backends_cross_platform_capabilities(self) -> None:
        with mock.patch("ctxproof.execsec.sys.platform", "darwin"), mock.patch(
            "ctxproof.execsec.shutil.which",
            side_effect=lambda b: f"/usr/bin/{b}" if b in {"sandbox-exec", "podman"} else None,
        ):
            darwin_backends = detect_sandbox_backends()
            self.assertIn("sandbox-exec", darwin_backends)
            self.assertIn("podman", darwin_backends)
            self.assertIn("windows-job-object", darwin_backends)
            self.assertTrue(darwin_backends["sandbox-exec"].available)
            self.assertTrue(darwin_backends["sandbox-exec"].isolated)
            self.assertEqual(darwin_backends["sandbox-exec"].isolation_level, "isolated")
            self.assertTrue(darwin_backends["sandbox-exec"].network_restricted)
            self.assertTrue(darwin_backends["podman"].available)
            self.assertTrue(darwin_backends["podman"].isolated)
            self.assertEqual(darwin_backends["podman"].isolation_level, "isolated")
            self.assertTrue(darwin_backends["podman"].network_restricted)
            self.assertFalse(darwin_backends["bwrap"].available)
            self.assertFalse(darwin_backends["firejail"].available)

        with mock.patch("ctxproof.execsec.sys.platform", "linux"), mock.patch(
            "ctxproof.execsec.shutil.which",
            side_effect=lambda b: f"/usr/bin/{b}" if b == "sandbox-exec" else None,
        ):
            linux_backends = detect_sandbox_backends()
            self.assertFalse(linux_backends["sandbox-exec"].available)
            self.assertFalse(linux_backends["podman"].available)

        # Windows Job Object must never claim to be an isolated OS filesystem/network sandbox.
        with mock.patch.object(execsec.os, "name", "nt"):
            nt_backends = detect_sandbox_backends()
            wjo = nt_backends["windows-job-object"]
            self.assertTrue(wjo.available)
            self.assertFalse(wjo.isolated)
            self.assertEqual(wjo.isolation_level, "resource-bounded")
            self.assertFalse(wjo.network_restricted)
            self.assertIn("NOT a filesystem or network OS sandbox", wjo.notes)

        with mock.patch.object(execsec.os, "name", "posix"):
            posix_backends = detect_sandbox_backends()
            self.assertFalse(posix_backends["windows-job-object"].available)
            self.assertFalse(posix_backends["windows-job-object"].isolated)
            self.assertEqual(posix_backends["windows-job-object"].isolation_level, "resource-bounded")

    def test_select_backend_fail_closed_even_with_allow_unsafe(self) -> None:
        with mock.patch("ctxproof.execsec.shutil.which", return_value=None):
            # require_sandbox=True MUST fail closed even when allow_unsafe=True.
            for pref in ("auto", "none", "windows-job-object"):
                if pref == "windows-job-object" and os.name != "nt":
                    continue
                with self.assertRaises(ExecutionSecurityError):
                    select_backend(
                        ExecutionPolicy(
                            allow_execution=True,
                            require_sandbox=True,
                            allow_unsafe=True,
                            preferred_sandbox=pref,
                        )
                    )

            # On auto with require_sandbox=False, pick windows-job-object on nt, restricted-direct on posix.
            with mock.patch.object(execsec.os, "name", "nt"):
                nt_auto = select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="auto"))
                self.assertEqual(nt_auto.name, "windows-job-object")
                self.assertFalse(nt_auto.isolated)
                self.assertEqual(nt_auto.isolation_level, "resource-bounded")

            with mock.patch.object(execsec.os, "name", "posix"):
                posix_auto = select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="auto"))
                self.assertEqual(posix_auto.name, "restricted-direct")
                self.assertFalse(posix_auto.isolated)

                with self.assertRaises(ExecutionSecurityError):
                    select_backend(
                        ExecutionPolicy(allow_execution=True, preferred_sandbox="windows-job-object")
                    )

            none_cap = select_backend(ExecutionPolicy(allow_execution=True, preferred_sandbox="none"))
            self.assertEqual(none_cap.name, "restricted-direct")

        # Even if an isolated backend IS available, preferred_sandbox="none" + require_sandbox=True must fail closed.
        with mock.patch(
            "ctxproof.execsec.shutil.which",
            side_effect=lambda b: "/usr/bin/podman" if b == "podman" else None,
        ):
            with self.assertRaises(ExecutionSecurityError):
                select_backend(
                    ExecutionPolicy(
                        allow_execution=True,
                        require_sandbox=True,
                        allow_unsafe=True,
                        preferred_sandbox="none",
                    )
                )
            podman_cap = select_backend(
                ExecutionPolicy(allow_execution=True, require_sandbox=True, preferred_sandbox="podman")
            )
            self.assertEqual(podman_cap.name, "podman")
            self.assertTrue(podman_cap.isolated)

    def test_podman_and_sandbox_exec_command_wrapping_and_execute_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_dir = root / "work"
            argv = ("python", "-c", "print(1)")

            with mock.patch(
                "ctxproof.execsec.shutil.which",
                side_effect=lambda b: "/usr/bin/podman" if b == "podman" else None,
            ):
                pol_podman = ExecutionPolicy(
                    allow_execution=True,
                    require_sandbox=True,
                    preferred_sandbox="podman",
                    max_memory_mb=256,
                    writable_work_dir=work_dir,
                )
                cap_podman = select_backend(pol_podman)
                wrapped_podman = _wrap_command(argv, root, cap_podman, pol_podman)
                self.assertEqual(
                    wrapped_podman[:7],
                    ["podman", "run", "--rm", "--network=none", "--read-only", "-v", f"{root}:{root}:ro"],
                )
                self.assertIn(f"{work_dir}:{work_dir}:rw", wrapped_podman)
                self.assertIn("--memory", wrapped_podman)
                self.assertIn("256m", wrapped_podman)
                self.assertEqual(wrapped_podman[-3:], list(argv))

                fake_proc = mock.MagicMock()
                fake_proc.wait.return_value = 0
                fake_proc.pid = 999999
                fake_proc._handle = None
                with mock.patch("ctxproof.execsec.subprocess.Popen", return_value=fake_proc) as popen_mock:
                    res = execute_command(argv, root, pol_podman)
                called_cmd = popen_mock.call_args.args[0]
                self.assertEqual(
                    called_cmd[:7],
                    ["podman", "run", "--rm", "--network=none", "--read-only", "-v", f"{root}:{root}:ro"],
                )
                self.assertTrue(res.isolated)
                self.assertEqual(res.backend, "podman")
                self.assertTrue(res.network_restricted)
                self.assertEqual(res.provenance()["resource_bounds"]["max_memory_mb"], 256)

                pol_net = ExecutionPolicy(
                    allow_execution=True,
                    preferred_sandbox="podman",
                    allow_network_in_sandbox=True,
                )
                with mock.patch("ctxproof.execsec.subprocess.Popen", return_value=fake_proc) as popen_net:
                    res_net = execute_command(argv, root, pol_net)
                self.assertNotIn("--network=none", popen_net.call_args.args[0])
                self.assertFalse(res_net.network_restricted)

            with mock.patch("ctxproof.execsec.sys.platform", "darwin"), mock.patch(
                "ctxproof.execsec.shutil.which",
                side_effect=lambda b: "/usr/bin/sandbox-exec" if b == "sandbox-exec" else None,
            ):
                pol_sb = ExecutionPolicy(
                    allow_execution=True,
                    require_sandbox=True,
                    preferred_sandbox="sandbox-exec",
                )
                cap_sb = select_backend(pol_sb)
                dash_argv = ("-weird-flag", "--help")
                wrapped_sb = _wrap_command(dash_argv, root, cap_sb, pol_sb)
                self.assertEqual(
                    wrapped_sb,
                    [
                        "sandbox-exec",
                        "-p",
                        "(version 1)(deny default)(allow process*)(allow file-read*)",
                        "--",
                        "-weird-flag",
                        "--help",
                    ],
                )

                fake_proc = mock.MagicMock()
                fake_proc.wait.return_value = 0
                fake_proc.pid = 999999
                fake_proc._handle = None
                with mock.patch("ctxproof.execsec.subprocess.Popen", return_value=fake_proc) as popen_sb:
                    res_sb = execute_command(argv, root, pol_sb)
                self.assertEqual(
                    popen_sb.call_args.args[0],
                    [
                        "sandbox-exec",
                        "-p",
                        "(version 1)(deny default)(allow process*)(allow file-read*)",
                        "--",
                        *argv,
                    ],
                )
                self.assertEqual(res_sb.backend, "sandbox-exec")
                self.assertTrue(res_sb.isolated)
                self.assertTrue(res_sb.network_restricted)

    def test_windows_job_object_mocked_bounds_and_oserror_fallback(self) -> None:
        captured_info: list[_JOBOBJECT_EXTENDED_LIMIT_INFORMATION] = []

        def fake_set_info(job_h: object, info_class: int, ptr: object, size: int) -> int:
            # Copy struct bytes from the ctypes pointer passed via byref().
            buf = (ctypes.c_char * size).from_address(ctypes.addressof(ptr._obj))  # type: ignore[attr-defined]
            parsed = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION.from_buffer_copy(bytes(buf))
            captured_info.append(parsed)
            return 1

        fake_k32 = mock.MagicMock()
        fake_k32.CreateJobObjectW.return_value = 4242
        fake_k32.SetInformationJobObject.side_effect = fake_set_info
        fake_k32.AssignProcessToJobObject.return_value = 1
        fake_k32.CloseHandle.return_value = 1
        fake_windll = types.SimpleNamespace(kernel32=fake_k32)

        with mock.patch.object(ctypes, "windll", fake_windll, create=True):
            job = _create_windows_job(max_memory_mb=128, max_cpu_seconds=7)
            self.assertIsNotNone(job)
            assert job is not None
            self.assertEqual(len(captured_info), 1)
            flags = captured_info[0].BasicLimitInformation.LimitFlags
            self.assertTrue(flags & _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
            self.assertTrue(flags & _JOB_OBJECT_LIMIT_PROCESS_MEMORY)
            self.assertTrue(flags & _JOB_OBJECT_LIMIT_JOB_MEMORY)
            self.assertEqual(captured_info[0].ProcessMemoryLimit, 128 * 1024 * 1024)
            self.assertEqual(captured_info[0].JobMemoryLimit, 128 * 1024 * 1024)
            self.assertEqual(captured_info[0].BasicLimitInformation.PerJobUserTimeLimit, 7 * 10_000_000)

            fake_proc = mock.MagicMock()
            fake_proc._handle = 777
            fake_proc.pid = 888
            self.assertTrue(_assign_windows_job(job, fake_proc))
            fake_k32.AssignProcessToJobObject.assert_called_once_with(4242, 777)
            job.close()
            fake_k32.CloseHandle.assert_called_once_with(4242)

            # Fallback when CreateJobObjectW raises OSError
            fake_k32.CreateJobObjectW.side_effect = OSError("denied")
            self.assertIsNone(_create_windows_job(max_memory_mb=64))
            fake_k32.CreateJobObjectW.side_effect = None

            # Fallback when SetInformationJobObject fails (must close handle)
            fake_k32.CloseHandle.reset_mock()
            fake_k32.SetInformationJobObject.side_effect = None
            fake_k32.SetInformationJobObject.return_value = 0
            self.assertIsNone(_create_windows_job(max_memory_mb=64))
            fake_k32.CloseHandle.assert_called_once_with(4242)

            # Fallback when AssignProcessToJobObject raises OSError
            fake_k32.SetInformationJobObject.return_value = 1
            job2 = _create_windows_job()
            self.assertIsNotNone(job2)
            fake_k32.AssignProcessToJobObject.side_effect = OSError("cannot assign")
            self.assertFalse(_assign_windows_job(job2, fake_proc))
            if job2 is not None:
                job2.close()

        if os.name == "nt":
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with mock.patch("ctxproof.execsec._create_windows_job", return_value=None):
                    res_fallback = execute_command(
                        [sys.executable, "-c", "print('fallback-ok')"],
                        root,
                        ExecutionPolicy(allow_execution=True, max_memory_mb=256),
                    )
                self.assertEqual(res_fallback.exit_code, 0)
                self.assertIn("fallback-ok", res_fallback.stdout)
                self.assertFalse(res_fallback.provenance()["resource_bounds"]["windows_job_object"])

    @unittest.skipUnless(os.name == "nt", "Live Windows Job Object enforcement runs on Windows")
    def test_windows_job_object_live_execution_and_memory_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pol = ExecutionPolicy(
                allow_execution=True,
                max_memory_mb=256,
                max_cpu_seconds=10,
                timeout_seconds=15,
            )
            res = execute_command(
                [sys.executable, "-c", "import time; time.sleep(0.05); print('job-ok')"],
                root,
                pol,
            )
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.backend, "windows-job-object")
            self.assertFalse(res.isolated)
            self.assertEqual(res.isolation_level, "resource-bounded")
            self.assertFalse(res.network_restricted)
            self.assertIn("job-ok", res.stdout)
            prov = res.provenance()
            bounds = prov["resource_bounds"]
            assert isinstance(bounds, dict)
            self.assertTrue(bounds["windows_job_object"])
            self.assertFalse(bounds["posix_rlimits"])
            self.assertEqual(bounds["max_memory_mb"], 256)
            self.assertEqual(bounds["max_cpu_seconds"], 10)

            tight_pol = ExecutionPolicy(allow_execution=True, max_memory_mb=48, timeout_seconds=15)
            oom_res = execute_command(
                [sys.executable, "-c", "b = bytearray(128 * 1024 * 1024); print('unexpected')"],
                root,
                tight_pol,
            )
            self.assertNotEqual(oom_res.exit_code, 0)
            self.assertNotIn("unexpected", oom_res.stdout)

    def test_posix_rlimit_preexec_behavior(self) -> None:
        fake_res = types.SimpleNamespace(
            RLIMIT_CPU=0,
            RLIMIT_AS=9,
            RLIM_INFINITY=-1,
            getrlimit=mock.Mock(return_value=(10, 10)),
            setrlimit=mock.Mock(),
        )
        with mock.patch("ctxproof.execsec.resource", fake_res):
            self.assertIsNone(_make_posix_preexec(None, None))

            fn = _make_posix_preexec(20, 256)
            self.assertIsNotNone(fn)
            assert fn is not None
            fn()
            # Existing hard limit 10 clamps requested 20 -> (10, 10); RLIMIT_AS clamped to 10 too here.
            fake_res.setrlimit.assert_any_call(0, (10, 10))

            fake_res.setrlimit.reset_mock()
            fake_res.getrlimit.return_value = (-1, -1)
            fn()
            fake_res.setrlimit.assert_any_call(0, (20, 20))
            fake_res.setrlimit.assert_any_call(9, (256 * 1024 * 1024, 256 * 1024 * 1024))

            # Must not raise if setrlimit raises ValueError/OSError inside child preexec
            fake_res.setrlimit.side_effect = OSError("unsupported")
            fn()

    def test_execute_command_redacts_secrets_from_stdout_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jwt_tok = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abcDEF1234567890"])
            gh_tok = "ghp_" + "9fK2mQ7xR4tV8wZ1nC6bH3jL5sD0pY2aE7uG"
            runtime_val = "CUSTOM_RUNTIME_" + "TOKEN_ABCD"
            pol = ExecutionPolicy(allow_execution=True, timeout_seconds=10)
            res = execute_command(
                [
                    sys.executable,
                    "-c",
                    f"import sys; print('out=' + '{jwt_tok}'); "
                    f"print('err=' + '{gh_tok}' + ' ' + '{runtime_val}', file=sys.stderr)",
                ],
                root,
                pol,
                env_secrets=[runtime_val],
            )
            self.assertEqual(res.exit_code, 0)
            self.assertNotIn(jwt_tok, res.stdout)
            self.assertNotIn(gh_tok, res.stderr)
            self.assertNotIn(runtime_val, res.stderr)
            self.assertIn("[REDACTED]", res.stdout)
            self.assertIn("[REDACTED]", res.stderr)


if __name__ == "__main__":
    unittest.main()
