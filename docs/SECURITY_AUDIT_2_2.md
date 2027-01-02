# Security Audit Report — ctxproof v2.2.0 (`release/v2.2.0`)

Audit date: 2027-01-02  
Branch audited: `release/v2.2.0` (branched from `main` at baseline commit `315ae35` / `v2.1.0`)  
Reference baseline: [docs/engineering/BASELINE_AUDIT_2_2.md](engineering/BASELINE_AUDIT_2_2.md)

## Scope & verification method

This report documents security issues identified during the v2.2.0 audit and hardening cycle across the `ctxproof` verification engine, exact code mitigations present in the inspected working tree, items still pending Stage C integration, and residual risks.

- **Inspection basis:** Direct static source and test review of `ctxproof/` and `tests/` (`lang_parsers.py`, `astpy.py`, `catalog.py`, `analyzers.py`, `languages.py`, `agent.py`, `test_evidence.py`, `archives.py`, `evidence.py`, `policy.py`, `signing.py`, `execsec.py`, `mcp.py`, `cli.py`, `paths.py`, `budgets.py`, `rules/python_ast.py`, `rules/tests.py`, `rules/security_extra.py`, and `tests/test_archives.py`, `tests/test_lang_parsers.py`, `tests/test_catalog.py`).
- **Execution caveat:** No live `unittest`, coverage, fuzz, or benchmark commands were executed during this documentation-audit pass; baseline run figures (`353` tests, `91.74%` statement / `84.84%` branch coverage on `315ae35`) are cited strictly from [BASELINE_AUDIT_2_2.md](engineering/BASELINE_AUDIT_2_2.md) and [TEST_RESULTS.md](engineering/TEST_RESULTS.md). No new pass counts are claimed for uncommitted or post-baseline changes.

---

## Summary matrix

| ID | Severity | Component(s) | Status on `release/v2.2.0` |
|---|---|---|---|
| `S-22-01` | High | [ctxproof/archives.py](../ctxproof/archives.py) | **Mitigated in code** (Stage B) |
| `S-22-02` | High | [ctxproof/archives.py](../ctxproof/archives.py), [ctxproof/evidence.py](../ctxproof/evidence.py) | **Mitigated in code** (Stage B) |
| `S-22-03` | Medium | [ctxproof/signing.py](../ctxproof/signing.py) | **Mitigated in code** (Stage B) |
| `S-22-04` | High | [ctxproof/policy.py](../ctxproof/policy.py), [ctxproof/signing.py](../ctxproof/signing.py) | **Mitigated in code** (Stage B) |
| `S-22-05` | High | [ctxproof/test_evidence.py](../ctxproof/test_evidence.py), [ctxproof/evidence.py](../ctxproof/evidence.py) | **Mitigated in code** (Stage B) |
| `S-22-06` | Medium | [ctxproof/lang_parsers.py](../ctxproof/lang_parsers.py), [ctxproof/astpy.py](../ctxproof/astpy.py), [ctxproof/rules/security_extra.py](../ctxproof/rules/security_extra.py), [ctxproof/rules/python_ast.py](../ctxproof/rules/python_ast.py), [ctxproof/rules/tests.py](../ctxproof/rules/tests.py) | **Mitigated in code** (Stage A) |
| `S-22-07` | Medium | [ctxproof/agent.py](../ctxproof/agent.py) | **Mitigated in code** (Stage A) |
| `S-22-08` | High | [ctxproof/execsec.py](../ctxproof/execsec.py), [ctxproof/cli.py](../ctxproof/cli.py) | **Mitigated in code** (Stage C) |
| `S-22-09` | Medium | [ctxproof/mcp.py](../ctxproof/mcp.py), [ctxproof/cli.py](../ctxproof/cli.py), [ctxproof/render.py](../ctxproof/render.py), [ctxproof/scanner.py](../ctxproof/scanner.py) | **Mitigated in code** (Stage C) |

---

## Detailed findings, exact mitigations, and residual risks

### S-22-01 — Archive traversal (zip-slip), symlink extraction, duplicate members, and spoofed-header zip-bombs
- **Component:** [ctxproof/archives.py](../ctxproof/archives.py)
- **Issue:** Offline `.zip` verification bundles can be attacker-crafted with `..` or backslash/absolute member paths, UNIX symlink entries (`stat.S_IFLNK`), duplicate archive entries shadowing verified contents, or spoofed uncompressed-size ZIP central-directory headers hiding multi-gigabyte deflate payloads.
- **Exact code mitigation:**
  - `validate_zip_archive` refuses symlink archive files (`archive_path.is_symlink()`), rejects archives exceeding `max_entries=256`, checks `_is_zip_symlink` (`(info.external_attr >> 16) & 0o170000 == stat.S_IFLNK`), validates member paths via `_validate_member_name` (rejecting `\`, leading `/`, `PurePosixPath.is_absolute()`, `.`/`..`/empty segments, and `paths.has_unsafe_path_shape`), and rejects duplicate normalized names (`if clean_name in members: raise ArchiveSecurityError(...)`).
  - To defeat spoofed ZIP headers, `validate_zip_archive` checks **both** `info.file_size > max_entry_bytes` (`8 MiB`) **and** the actual streamed decompressed byte count (`while chunk := handle.read(65_536)` checking `len(buf) > max_entry_bytes`, `total_uncompressed > max_total_bytes` (`32 MiB`), and `actual_size / max(1, info.compress_size) > max_compression_ratio` (`100.0`) when `actual_size > 65_536`).
  - `safe_extract_zip` additionally verifies post-resolution containment via `os.path.commonpath([resolved_dest, resolved_target]) == resolved_dest`.
  - Unit tests in [tests/test_archives.py](../tests/test_archives.py) exercise zip-slip, symlinks, compression ratio bombs, and duplicate members.
- **Residual risk:** A valid non-symlink entry with compression ratio <= `100.0` and total uncompressed size <= `32 MiB` is buffered in memory during `validate_zip_archive`; operators inspecting archives concurrently with local untrusted writers on destination directories remain subject to host filesystem permissions.

### S-22-02 — Untrusted archive trust-store injection in `ctxproof-bundle-v1`
- **Component:** [ctxproof/archives.py](../ctxproof/archives.py), [ctxproof/evidence.py](../ctxproof/evidence.py)
- **Issue:** If an offline bundle verifier ever loaded a trust store or public key bundled inside the `.zip` archive itself, an attacker could pair a forged manifest and signature with a self-generated trust store inside the same archive.
- **Exact code mitigation:**
  - `create_verification_bundle` writes only `bundle.json`, `manifest.json`, and optional `manifest.json.sig.json`, `report.json`, `contract.toml`, and `policy.toml` (never a trust store).
  - `verify_verification_bundle` (and wrapper `evidence.verify_bundle`) accepts `trust_store: Path | None` and `public_key_pem: bytes | None` strictly as explicit caller arguments and **never** loads keys or trust stores from `members` inside the archive.
  - Even when `manifest.json.sig.json` or embedded `public_key_pem` verifies mathematically, `verify_manifest_signatures` classifies the signer as `valid_untrusted` unless matched against an explicitly supplied trust store or operator public key; with `require_signature=True`, only `authenticity == "valid_trusted"` passes.
- **Residual risk:** Callers invoking `verify_verification_bundle` without `require_signature=True` or without `--trust-store`/`--public-key` accept unsigned or `valid_untrusted` bundles that pass SHA-256 checksums/digests; enforcing authenticity requires the operator to pass a trusted key source and `require_signature=True`.

### S-22-03 — Non-finite floats in canonical JSON & truncated key fingerprints
- **Component:** [ctxproof/signing.py](../ctxproof/signing.py)
- **Issue:** Python's `json.dumps` accepts `NaN` and `Infinity` by default (non-standard JSON that causes parser divergence across verification tools), and `16`-hex key IDs (`64` bits) have lower collision resistance than full SHA-256 digests when audited externally.
- **Exact code mitigation:**
  - `canonical_json_bytes` enforces `allow_nan=False` (raising `SigningError` on `NaN`/`Infinity`; tested in [tests/test_archives.py](../tests/test_archives.py)).
  - `compute_key_fingerprint` computes the full `sha256:<64-hex>` SPKI DER digest alongside `compute_key_id` (`16` hex chars), and `sign_policy_payload` records `key_fingerprint`.
- **Residual risk:** `trust_store` entries and signature lookups still key primarily by 16-hex `key_id` (`_KEY_ID_RE = ^[0-9a-f]{16}$`) for v2.1.0 backward compatibility; `trust_store` maintainers should verify full `key_fingerprint` out-of-band during key onboarding.

### S-22-04 — Policy inheritance weakening and unsigned operator policies
- **Component:** [ctxproof/policy.py](../ctxproof/policy.py), [ctxproof/signing.py](../ctxproof/signing.py)
- **Issue:** Composing organizational and project policies via inheritance (`extends`) could let a child policy silently relax `fail_on`, `min_confidence`, signature/sandbox/coverage requirements, command allowlists, or file budgets; unsigned external policy files could also be modified on disk without detection.
- **Exact code mitigation:**
  - `load_policy` resolves `extends` up to `_MAX_INHERITANCE_DEPTH = 4`, tracks real paths in `_seen` to reject cycles, and enforces `ensure_policy_outside_repo` (unless `allow_in_repo=True` explicitly in tests).
  - `_merge_policies` raises `PolicyError` on any weakening conflict: lower `fail_on` strictness, lower `min_confidence`, setting `false` on inherited boolean protections (`require_sandbox`, `require_signature`, `require_policy_signature`, `require_complete_coverage`, `require_fresh_evidence`, `require_structured_tests`, `block_config_weakening`), setting `allow_execution=true` when `parent.allow_execution_locked` is true, raising `max_files`/`max_lines`/`max_risk_score`, lowering `min_tests`, or adding entries to `allowed_paths`, `allowed_commands`, or `allowed_package_sources` not present in the parent.
  - Added supply-chain controls (`blocked_packages`, `allowed_package_sources`) and `required_claims` enforcement in `evaluate_policy`.
  - Detached Ed25519 policy signatures use domain separation `POLICY_SIGNATURE_DOMAIN = b"ctxproof-policy-signature-v1\0"` (`sign_policy_payload`, `verify_policy_signature`), enforced when `require_signature=True` or `require_policy_signature=True`.
- **Residual risk:** `blocked_packages` and `allowed_package_sources` scan added diff lines in recognized dependency manifests using boundary regexes and `_URL_RE`, so transitive lockfile dependencies or obfuscated URLs not matching added diff lines are not resolved without external SCA/SBOM tooling.

### S-22-05 — Duplicate, conflicting, or fabricated test reports and contradictory manifests
- **Component:** [ctxproof/test_evidence.py](../ctxproof/test_evidence.py), [ctxproof/evidence.py](../ctxproof/evidence.py)
- **Issue:** Crafted or corrupted JUnit XML / TAP reports could contain duplicate test case names with conflicting outcomes (`passed` + `failed`), mismatched `<testsuite>` summary attributes vs `<testcase>` elements, mismatched TAP `1..N` plan counts, or impossible arithmetic (`passed + failed + errors + skipped > discovered`); schema 2 manifests could also carry mismatched claim statuses vs `verdict`.
- **Exact code mitigation:**
  - `parse_junit_xml_report` and `parse_tap_report` populate `duplicate_cases`, `conflicting_cases`, and `attribute_mismatch`.
  - `run_and_collect_test_evidence` sets `count_mismatch = True` when `attribute_mismatch` or `conflicting_cases` is non-empty, when `tests_passed + tests_failed + test_errors + tests_skipped > tests_discovered`, or when `tests_passed + tests_failed + test_errors != tests_executed`, propagating into `contradictory = True` so `agent._check_test_passes` refutes the claim.
  - `evidence._validate_v2_blocks` rejects duplicate claim IDs in `verification.claims` and rejects manifests where `verdict == "verified"` while any `required` claim has `status != "verified"`.
- **Residual risk:** Structured report checks validate internal consistency and freshness (`mtime_ns` + SHA-256) of reported results; they cannot prove that a test suite ran meaningful behavioral assertions against production code (mitigated partially by `TST004` on changed test files).

### S-22-06 — Comment/string false positives in non-Python code & Python AST suppression/dead-code/dataflow blind spots
- **Component:** [ctxproof/lang_parsers.py](../ctxproof/lang_parsers.py), [ctxproof/astpy.py](../ctxproof/astpy.py), [ctxproof/rules/security_extra.py](../ctxproof/rules/security_extra.py), [ctxproof/rules/python_ast.py](../ctxproof/rules/python_ast.py), [ctxproof/rules/tests.py](../ctxproof/rules/tests.py)
- **Issue:** Pre-v2.2.0 non-Python scanning relied on line regexes susceptible to multi-line comments and strings; Python AST lacked checks for silent broad/bare exception swallowing, unreachable code, vacuous test assertions, and intraprocedural unvalidated input-to-sink dataflow.
- **Exact code mitigation:**
  - [lang_parsers.py](../ctxproof/lang_parsers.py) implements bounded (`MAX_LEXER_CHARS = 512_000`) stdlib lexers masking comments/strings across 16 language identifiers; `security_extra.py` masks comments before `SEC001`/`SEC002` matching on non-Python files.
  - Catalog expanded to `25` rules: `AST003` (`silent_exception_handlers` + empty JS/TS/Java/C#/C++/PHP `catch` blocks), `AST004` (`unreachable_statements` after `return`/`raise`/`break`/`continue`), and `TST004` (`weak_test_assertions` + lexed tautological assertions).
  - `astpy.python_dataflow_hits` performs intraprocedural taint tracking from function parameters and external input calls/subscripts to dangerous sinks (`eval`/`exec`/`os.system`/`os.popen`/`subprocess(..., shell=True)` and SQL `.execute(...)`).
- **Residual risk:** `lex_source` truncates analysis past `512_000` characters per file; non-Python extractors are lexical/syntactic rather than full compilers or typecheckers; `python_dataflow_hits` is intraprocedural only (aliasing across calls or object fields is out of scope) and is currently exposed as an AST helper rather than a standalone `catalog.py` rule.

### S-22-07 — Coarse verification states obscuring partial or unverifiable outcomes
- **Component:** [ctxproof/agent.py](../ctxproof/agent.py)
- **Issue:** A 3-state verdict (`verified` / `failed` / `unverified`) obscured whether an unverified outcome resulted from missing analyzer support versus missing execution authorization, and gave no visibility when optional claims failed under a `verified` required verdict.
- **Exact code mitigation:**
  - Added `VERIFICATION_STATES` (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`), `VerificationResult.effective_state`, and per-claim `state`, `evidence_source`, `confidence_limitations`, and `remediation`.
- **Residual risk:** `POLICY_VIOLATION` and `NOT_APPLICABLE` are registered in `VERIFICATION_STATES`, while policy evaluation still surfaces separately through `PolicyEvaluation` and CLI exit code `1` rather than mutating `VerificationResult.verification_state` automatically inside `verify_contract`.

### S-22-08 — Cross-platform execution isolation & CLI secret scrubbing (`G-006`)
- **Resolved in Stage C:** [execsec.py](../ctxproof/execsec.py) implements `windows-job-object` (`resource-bounded` via `ctypes.windll.kernel32` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and memory/process caps), POSIX `resource.setrlimit`, optional rootless `podman` and macOS `sandbox-exec` probes, `allow_unsafe`, and fail-closed `--require-sandbox`; [cli.py](../ctxproof/cli.py) adds `doctor --sandbox`, `evidence bundle`/`verify-bundle`, `policy sign`, `--debug` with `redact_secrets`, and `--non-interactive`.
- **Residual risk:** On hosts lacking kernel/container sandbox runtimes, `--run-checks` applies resource bounds (`windows-job-object`) or `restricted-direct` without filesystem/network isolation; pass `--require-sandbox` when strict OS isolation is required.

### S-22-09 — 9-tool read-only MCP boundary, explainability & CI annotation helpers (`G-008`)
- **Resolved in Stage C:** [mcp.py](../ctxproof/mcp.py) exposes **9** read-only tools adding `ctxproof_verify_contract` (`run_checks=False`), `ctxproof_sandbox_status`, and `ctxproof_policy_status` with strict arg/path/UNC/policy-containment checks and error redaction. [scanner.py](../ctxproof/scanner.py) and [render.py](../ctxproof/render.py) populate `analyzer_capabilities`, `verification_limitations`, `finding_explanations`, XSS-safe `_md_code`, and `render_github_annotations` (`--annotations github`).
- **Residual risk:** Local MCP clients still run with host filesystem read privileges of the invoking user process; sensitive credentials outside the repo should stay out of world-readable workspace config.

---

## Overall residual risk posture

1. **OS/Toolchain TCB:** Compromised Python, `git`, OS kernels, or external container/sandbox runtimes are outside the trust boundary.
2. **Dynamic/Interprocedural Semantics:** Whole-program taint, reflection, macro expansion, and compiler type-checking remain outside `ctxproof`'s offline zero-dependency design scope.
3. **Key Custody:** Ed25519 signatures authenticate manifests and policies only as strongly as the operator protects private keys outside repositories and maintains `revoked_keys` in external trust stores.
4. **Cross-Platform Execution Verification:** Linux `bwrap`/`firejail`/`podman`/`setrlimit` and macOS `sandbox-exec` execution paths are verified via unit-test command-wrapping mocks on Windows hosts and full platform runs on Linux/macOS CI runners.
