#!/usr/bin/env python3
"""Build a standalone single-file ctxproof binary with PyInstaller and SHA256SUMS."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ctxproof import __version__  # noqa: E402

DEFAULT_ENTRYPOINT = REPO_ROOT / "packaging" / "pyinstaller_entry.py"
DEFAULT_DIST_DIR = REPO_ROOT / "dist-binary"
DEFAULT_WORK_DIR = REPO_ROOT / "build" / "pyinstaller"
DEFAULT_SPEC_DIR = REPO_ROOT / "build" / "pyinstaller"
DEFAULT_BINARY_NAME = "ctxproof"
SMOKE_TIMEOUT_SECONDS = 30


def platform_binary_name(name: str = DEFAULT_BINARY_NAME, *, platform_name: str | None = None) -> str:
    """Return the platform-appropriate executable filename for ``name``."""

    plat = (platform_name if platform_name is not None else sys.platform).lower()
    if plat.startswith("win") or (platform_name is None and os.name == "nt"):
        return name if name.lower().endswith(".exe") else f"{name}.exe"
    return name


def build_pyinstaller_command(
    *,
    python_executable: str = sys.executable,
    entrypoint: Path = DEFAULT_ENTRYPOINT,
    name: str = DEFAULT_BINARY_NAME,
    dist_dir: Path = DEFAULT_DIST_DIR,
    work_dir: Path = DEFAULT_WORK_DIR,
    spec_dir: Path = DEFAULT_SPEC_DIR,
    repo_root: Path = REPO_ROOT,
) -> list[str]:
    """Assemble the deterministic PyInstaller invocation for a single-file binary."""

    return [
        python_executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        name,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--paths",
        str(repo_root),
        "--collect-submodules",
        "ctxproof",
        "--hidden-import",
        "ctxproof.cli",
        "--hidden-import",
        "ctxproof.mcp",
        "--hidden-import",
        "ctxproof.hooks",
        str(entrypoint),
    ]


def sha256_file(path: Path) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``path``."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_sha256sums(dist_dir: Path, artifacts: list[Path]) -> Path:
    """Write GNU ``sha256sum``-compatible ``SHA256SUMS`` inside ``dist_dir``."""

    lines: list[str] = []
    for artifact in sorted(artifacts, key=lambda p: p.name):
        if not artifact.is_file():
            raise FileNotFoundError(f"built artifact not found for checksum: {artifact}")
        lines.append(f"{sha256_file(artifact)}  {artifact.name}")
    sums_path = dist_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return sums_path


def verify_sha256sums(sums_path: Path) -> bool:
    """Verify every digest recorded in ``sums_path`` against files in its directory."""

    if not sums_path.is_file():
        return False
    base_dir = sums_path.parent
    lines = [line.strip() for line in sums_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        return False
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            return False
        expected, rel_name = parts[0].lower(), parts[1].lstrip("*")
        target = base_dir / rel_name
        if not target.is_file():
            return False
        if sha256_file(target) != expected:
            return False
    return True


def run_smoke_test(binary_path: Path, *, repo_root: Path = REPO_ROOT) -> list[dict[str, object]]:
    """Run basic offline smoke checks against the built native executable."""

    if not binary_path.is_file():
        raise RuntimeError(f"built binary not found: {binary_path}")

    results: list[dict[str, object]] = []
    checks: tuple[tuple[str, list[str]], ...] = (
        ("version", ["--version"]),
        ("rules", ["rules", "--json"]),
        ("doctor", ["doctor", "--json"]),
    )
    for label, cli_args in checks:
        cmd = [str(binary_path), *cli_args]
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SMOKE_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"smoke check '{label}' failed with exit {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        if label == "version":
            if f"ctxproof {__version__}" not in proc.stdout:
                raise RuntimeError(f"unexpected --version output: {proc.stdout!r}")
        elif label == "rules":
            parsed = json.loads(proc.stdout)
            if not isinstance(parsed, list) or len(parsed) < 25:
                raise RuntimeError(f"unexpected rules --json payload length: {len(parsed) if isinstance(parsed, list) else type(parsed)}")
        elif label == "doctor":
            parsed = json.loads(proc.stdout)
            if not isinstance(parsed, dict) or parsed.get("tool") != "ctxproof" or parsed.get("version") != __version__:
                raise RuntimeError("unexpected doctor --json payload")
        results.append({"check": label, "command": cmd, "exit_code": proc.returncode, "ok": True})
    return results


def _pyinstaller_available(python_executable: str) -> bool:
    if Path(python_executable).resolve() == Path(sys.executable).resolve():
        return importlib.util.find_spec("PyInstaller") is not None
    proc = subprocess.run(
        [python_executable, "-m", "PyInstaller", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return proc.returncode == 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a standalone ctxproof binary using PyInstaller and generate SHA256SUMS."
    )
    parser.add_argument(
        "--distpath",
        "--dist-dir",
        dest="dist_dir",
        default=str(DEFAULT_DIST_DIR),
        help=f"Output directory for built binary and SHA256SUMS (default: {DEFAULT_DIST_DIR})",
    )
    parser.add_argument(
        "--workpath",
        default=str(DEFAULT_WORK_DIR),
        help=f"PyInstaller work directory (default: {DEFAULT_WORK_DIR})",
    )
    parser.add_argument(
        "--specpath",
        default=str(DEFAULT_SPEC_DIR),
        help=f"PyInstaller spec output directory (default: {DEFAULT_SPEC_DIR})",
    )
    parser.add_argument(
        "--name",
        default=DEFAULT_BINARY_NAME,
        help=f"Executable base name (default: {DEFAULT_BINARY_NAME})",
    )
    parser.add_argument(
        "--python",
        dest="python_executable",
        default=sys.executable,
        help="Python interpreter containing PyInstaller (default: current Python)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the PyInstaller build plan without executing PyInstaller or writing files",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Execute --version, rules --json, and doctor --json against the built binary",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit build or dry-run output as JSON",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    dist_dir = Path(args.dist_dir).resolve()
    work_dir = Path(args.workpath).resolve()
    spec_dir = Path(args.specpath).resolve()
    entrypoint = DEFAULT_ENTRYPOINT.resolve()

    if not entrypoint.is_file():
        print(f"ctxproof build_binary: missing entrypoint: {entrypoint}", file=sys.stderr)
        return 2

    binary_path = dist_dir / platform_binary_name(args.name)
    cmd = build_pyinstaller_command(
        python_executable=args.python_executable,
        entrypoint=entrypoint,
        name=args.name,
        dist_dir=dist_dir,
        work_dir=work_dir,
        spec_dir=spec_dir,
        repo_root=REPO_ROOT,
    )

    if args.dry_run:
        plan = {
            "dry_run": True,
            "version": __version__,
            "command": cmd,
            "command_shell": shlex.join(cmd),
            "binary_path": str(binary_path),
            "sha256sums_path": str(dist_dir / "SHA256SUMS"),
            "smoke_test_planned": bool(args.smoke_test),
        }
        if args.json:
            print(json.dumps(plan, indent=2, ensure_ascii=False))
        else:
            print(f"Dry run (ctxproof {__version__}):")
            print(f"  Command:    {plan['command_shell']}")
            print(f"  Binary:     {binary_path}")
            print(f"  Checksums:  {dist_dir / 'SHA256SUMS'}")
            if args.smoke_test:
                print("  Smoke test: --version, rules --json, doctor --json")
        return 0

    if not _pyinstaller_available(args.python_executable):
        print(
            "ctxproof build_binary: PyInstaller is not installed for "
            f"{args.python_executable}. Install it with: {args.python_executable} -m pip install pyinstaller",
            file=sys.stderr,
        )
        return 2

    dist_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    spec_dir.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    if proc.returncode != 0:
        print(f"ctxproof build_binary: PyInstaller failed with exit {proc.returncode}", file=sys.stderr)
        return proc.returncode or 1

    if not binary_path.is_file():
        print(f"ctxproof build_binary: expected binary not produced at {binary_path}", file=sys.stderr)
        return 1

    sums_path = write_sha256sums(dist_dir, [binary_path])
    if not verify_sha256sums(sums_path):
        print(f"ctxproof build_binary: SHA256SUMS verification failed at {sums_path}", file=sys.stderr)
        return 1

    smoke_results: list[dict[str, object]] = []
    if args.smoke_test:
        try:
            smoke_results = run_smoke_test(binary_path, repo_root=REPO_ROOT)
        except Exception as exc:
            print(f"ctxproof build_binary: smoke test failed: {exc}", file=sys.stderr)
            return 1

    summary = {
        "dry_run": False,
        "version": __version__,
        "binary_path": str(binary_path),
        "sha256": sha256_file(binary_path),
        "sha256sums_path": str(sums_path),
        "smoke_tests": smoke_results,
    }
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"Built binary: {binary_path}")
        print(f"SHA-256:      {summary['sha256']}")
        print(f"Checksums:    {sums_path}")
        if smoke_results:
            print(f"Smoke tests:  {len(smoke_results)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
