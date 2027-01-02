# Native Binary Distribution (PyInstaller)

`ctxproof` can be packaged into a standalone single-file native executable via
[scripts/build_binary.py](../scripts/build_binary.py) and
[packaging/pyinstaller_entry.py](../packaging/pyinstaller_entry.py). This allows
running `ctxproof` on machines without a local Python installation.

> **Runtime requirement:** `git` is still required on `PATH` for repository
> diff and status inspection. `ctxproof` remains 100% offline with zero mandatory
> Python runtime dependencies.

---

## Building locally

Install `pyinstaller` into the Python interpreter used to build (kept separate from
`ctxproof`'s zero-dependency runtime):

```bash
python -m pip install "pyinstaller>=6.0,<7.0"
```

Preview the exact build command without modifying files:

```bash
python scripts/build_binary.py --dry-run
```

Build the standalone binary, emit `SHA256SUMS`, and run smoke tests (`--version`,
`rules --json`, and `doctor --json`):

```bash
python scripts/build_binary.py --distpath dist-binary --smoke-test
```

Outputs are written to `dist-binary/`:

- Windows: `dist-binary/ctxproof.exe` and `dist-binary/SHA256SUMS`
- Linux / macOS: `dist-binary/ctxproof` and `dist-binary/SHA256SUMS`

---

## Platform verification status

- **Windows (`windows-latest`):** Targets `dist-binary/ctxproof.exe` using
  `scripts/build_binary.py` and `packaging/pyinstaller_entry.py`. Verify locally
  with `--smoke-test` on the target Windows host before distributing.
- **Linux (`ubuntu-latest`) & macOS (`macos-latest`):** PyInstaller does not
  cross-compile binaries across operating systems. Linux and macOS executables
  are built and smoke-tested on GitHub Actions runners via
  [.github/workflows/release-binaries.yml](../.github/workflows/release-binaries.yml).

---

## Verifying SHA-256 checksums

Every build generates a GNU `sha256sum`-compatible `SHA256SUMS` file alongside
the binary.

On Linux:

```bash
cd dist-binary
sha256sum -c SHA256SUMS
```

On macOS:

```bash
cd dist-binary
shasum -a 256 -c SHA256SUMS
```

On Windows PowerShell:

```powershell
Get-FileHash .\dist-binary\ctxproof.exe -Algorithm SHA256
Get-Content .\dist-binary\SHA256SUMS
```

For signed evidence manifests and Ed25519 trust stores, see
[docs/SIGNING.md](SIGNING.md) and the main [README](../README.md).
