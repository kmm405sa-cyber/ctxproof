# CTXPROOF v2.2.0 Baseline Audit Report

Audit date: 2027-01-02  
Baseline commit: `315ae35` (`v2.1.0` tip on `main`, branched into `release/v2.2.0`)  

## 1. Baseline Repository & PyPI Parity

- **Python package:** `ctxproof 2.1.0` (`38` runtime modules across `ctxproof/` and `ctxproof/rules/`, `0` mandatory dependencies, optional `[signing]`).
- **Tests:** `40` test modules (`353` tests total).
- **Live baseline run (`coverage run --branch` on Windows CPython 3.11.1 `.venv`):**
  - `353` collected: `350` passed, `3` skipped (Windows symlink privilege), `0` failed (`206.80s`).
  - Coverage: **6,234 statements (515 missed = 91.74%), 2,560 branches (330 partial), 90% combined**.
  - Low-coverage spots noted: `ctxproof/paths.py` (`79%`), `ctxproof/signing.py` (`84%`), `ctxproof/rules/python_ast.py` (`89%`), `ctxproof/rules/tests.py` (`89%`), `ctxproof/mdlinks.py` (`89%`).
- **Baseline benchmark (`scripts/benchmark.py` on Windows 11 CPython 3.11.1, Git 2.56.1):**
  - `small` (`53` files, `6` changed): `scan_core=1116.32ms`, `warm_cache=1079.72ms`, `cli_check=2590.71ms`, `evidence_create=4533.44ms`, `peak_mem=64.29MB`.
  - `medium` (`503` files, `51` changed): `scan_core=1608.58ms`, `warm_cache=1379.59ms`, `cli_check=2939.41ms`, `evidence_create=5205.96ms`, `peak_mem=65.21MB`.
  - `large` (`1503` files, `101` changed): `scan_core=2405.71ms`, `warm_cache=1873.76ms`, `cli_check=3555.17ms`, `evidence_create=6391.3ms`, `peak_mem=65.44MB`.
  - `heavy_ast_binary`: `1345.52ms` (`262KB` binary + 60 async AST funcs).
- **PyPI (`https://pypi.org/pypi/ctxproof/json`) parity findings:**
  - `version=2.1.0`, `license_expression=MIT`, `requires_python>=3.11`, `requires_dist=['cryptography>=42.0; extra == "signing"', ...]` match `pyproject.toml`.
  - **Gap G-001 (PyPI README visuals):** PyPI long description references relative `assets/banner.png`, `assets/architecture.png`, and `assets/demo.png`, which require absolute GitHub raw URLs to render on `pypi.org/project/ctxproof/`.

## 2. Prioritized v2.2.0 Upgrade Gaps

| ID | Priority | Component | Confirmed Gap in v2.1.0 | v2.2.0 Remediation Target |
|---|---|---|---|---|
| G-001 | High | `pyproject.toml`, `README.md` | Relative `assets/*.png` & doc paths do not resolve cleanly inside PyPI long description. | Rewrite image/doc URLs reliably or validate rendered PyPI HTML with `twine check --strict`. |
| G-002 | High | `ctxproof/agent.py`, `ctxproof/model.py` | Only 3 verdict states (`verified`/`failed`/`unverified`) without `PARTIALLY_VERIFIED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`, or explicit claim-to-evidence provenance/confidence limitations. | Add normalized `verification_state` / per-claim `state` while keeping backward-compatible `verdict`/`status`, plus provenance, limitations, duplicate/contradictory detection. |
| G-003 | High | `ctxproof/astpy.py`, `ctxproof/lang_parsers.py`, `ctxproof/languages.py` | Missing `.luau`/`.sql` support; non-Python languages (`JS/TS`, `Go`, `Rust`, `Java`, `C/C++`, `C#`, etc.) use pure line regex without comment/string lexing or scope parsing; Python lacks basic intraprocedural data-flow, unreachable code, and silent except suppression checks. | Add Python AST data-flow & CFG checks (`AST003`, `AST004`, `TST004`), lexical syntax-aware tokenizers for JS/TS/Go/Rust/C-family/Shell/Lua/Luau/SQL, optional `[parsers]` Tree-sitter hook, and honest capability reporting. |
| G-004 | High | `ctxproof/signing.py`, `ctxproof/evidence.py`, `ctxproof/archives.py` | No verification bundle export/import, no archive zip-slip/bomb validation, no policy Ed25519 signatures, and canonical JSON allows non-finite floats. | Add bounded zip bundle export & offline verification, archive safety verifier, policy signing/verification, strict canonical JSON rejecting `NaN`/`Infinity`, and full SHA-256 key fingerprints. |
| G-005 | High | `ctxproof/policy.py` | No policy inheritance (`extends`), conflict detection, dependency source/package blocklists, or required-claim enforcement. | Add `extends` inheritance (outside-repo bounded), weakening/conflict rejection, dependency/coverage policy checks, and 6 domain example policies (`examples/policies/`). |
| G-006 | High | `ctxproof/execsec.py` | Windows/macOS lack process memory/CPU/process-count kernel bounds (`restricted-direct` only); no rootless `podman`/`docker` or Windows Job Object support; `cli._fail` does not scrub env secret literals. | Add Windows Job Object (`ctypes.windll.kernel32`) `resource-bounded` execution, POSIX `resource.setrlimit`, rootless `podman`/`docker` & macOS `sandbox-exec` probes, `doctor --sandbox`, and secret redaction on CLI errors. |
| G-007 | Medium | `ctxproof/test_evidence.py` | Does not explicitly detect fabricated math contradictions (`passed+failed > discovered`) or duplicate contradictory test case outcomes. | Detect inconsistent case counts, conflicting duplicate test case names, and negative counts deterministically. |
| G-008 | Medium | `ctxproof/mcp.py`, `ctxproof/render.py`, `ctxproof/cli.py` | MCP lacks read-only contract/sandbox/policy inspection tools and per-call timeout guard; renderers lack CI annotation format (`github`). | Add `ctxproof_verify_contract`, `ctxproof_sandbox_status`, `ctxproof_policy_status` (read-only), CI annotation `--format github`, and `--debug`/`--non-interactive` flags. |
| G-009 | Medium | `docs/`, `examples/`, `tests/` | Missing cross-agent guides (Claude Code, Codex, Cursor, Copilot, Gemini CLI, Cline, Roo Code, Aider), Jenkins/Azure/Bitbucket CI examples, static docs site, VS Code feasibility roadmap, comparison doc, community launch drafts, and tests for all new v2.2.0 controls. | Deliver complete docs, examples, static GitHub Pages docs site, comparative eval, community launch drafts, expanded tests, fuzz/mutation/benchmark validation, and clean dist/SBOM/checksums. |
