# CTXPROOF v2.2.0 Release Notes

**Independent verification for AI-generated code, backed by observable evidence and explicit trust policies.**

## Highlights

- **Multi-language lexical tokenizers (`ctxproof-lexer-v1`, 16 languages + Luau & SQL):** Deterministically strips comments and string literals (including nested Rust block comments, Lua long brackets, JS/TS regexes, and PowerShell block comments) to remove comment/string false positives in `SEC001`/`SEC002` and extract symbols, imports, empty `catch` blocks, and tautological assertions across JS/TS, Go, Rust, Java, C, C++, C#, Ruby, PHP, Bash, PowerShell, Lua, Luau, and SQL. Optional `[parsers]` detects `tree-sitter` safely at runtime without changing zero mandatory core dependencies (`dependencies = []`).
- **25-rule verification catalog (`AST003`, `AST004`, `TST004`) & Python intraprocedural dataflow:** Detects bare/broad silent `except:` handlers and empty JS/TS/Java/C#/PHP `catch` blocks (`AST003`), unreachable Python statements after `return`/`raise`/`break`/`continue` (`AST004`), and vacuous/tautological test assertions (`TST004`), alongside `astpy.python_dataflow_hits` intraprocedural taint tracking.
- **7 Verification States & Fabricated Test Evidence Detection:** Contracts report `VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, or `NOT_APPLICABLE` with per-claim provenance, limitations, and remediation; `test_evidence.py` flags duplicate/conflicting test case outcomes and attribute/count mismatches in JUnit XML and TAP reports.
- **Reproducible Cryptographic Verification Bundles (`ctxproof-bundle-v1`):** `ctxproof evidence bundle` and `ctxproof evidence verify-bundle` export and verify self-contained `.zip` archives with zip-slip, embedded symlink, duplicate-entry, spoofed-header zip-bomb, and empty-filename protections. Canonical JSON strictly rejects `NaN`/`Infinity` (`allow_nan=False`).
- **Monotonic Policy Inheritance (`extends`), Supply-Chain Controls & Policy Signing:** Supports multi-layer external policies with strict non-weakening conflict rejection, `blocked_packages`, `allowed_package_sources`, `max_risk_score`, `required_claims`, `ctxproof policy sign`, and six curated templates under `examples/policies/`.
- **Cross-Platform Execution Controls & Expanded Read-Only MCP (`9` tools):** Adds Windows Job Object (`windows-job-object`, explicitly labeled `resource-bounded`), POSIX `setrlimit`, optional `podman`/`sandbox-exec` probes, `ctxproof doctor --sandbox`, `--annotations github`, `--debug`, `--non-interactive`, and 3 new passive read-only MCP tools (`ctxproof_verify_contract`, `ctxproof_sandbox_status`, `ctxproof_policy_status`).
- **Ecosystem, Documentation & PyPI Visuals:** Fixed PyPI README asset rendering with absolute GitHub URLs, added setup guides/templates for 8 coding tools (`docs/AGENT_INTEGRATIONS.md`), 6 CI/CD templates (`examples/ci/` + `.github/workflows/ctxproof-reusable.yml`), a zero-tracker static GitHub Pages docs site (`docs/site/index.html`), comparative evaluation (`docs/COMPARISON.md`), and VS Code extension roadmap (`docs/VSCODE_ROADMAP.md`).

## Verification & Artifacts

- **Test Suite (Windows CPython `3.11.1`):** `407` tests (`404` passed, `3` Windows symlink skips, `0` failures); targeted zero-dependency runs (`78/78` passed) verified on CPython `3.12.16` and `3.13.18`.
- **Fuzzing & Mutation:** `1,650` Hypothesis fuzz cases across `11` targets (`0` failures); `42/60` (`70.0%`) sampled AST mutants killed across 6 security modules.
- **Supply Chain:** Built wheel and sdist (`twine check --strict` passed), CycloneDX 1.5 SBOM (`dist/ctxproof-2.2.0.cdx.json`), and `dist/SHA256SUMS`.
