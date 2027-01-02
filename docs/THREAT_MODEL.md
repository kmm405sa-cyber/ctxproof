# Threat Model

Version: 2.3.0 (`release/v2.3.0`).  
Methodology: Asset-centric STRIDE and trust-boundary analysis for offline static verification, optional Tree-sitter CST and lexical/Python AST analysis, symbol mapping and token packing, context rot and instruction validation, natural-language and structured contract evaluation, passive Stop hook integration, preview-first docs repair and diff-scoped formatting, constrained command execution, archive/bundle verification, cryptographic signing, and the read-only MCP stdio server when executed against untrusted repositories.

Scope: `ctxproof` CLI, analyzer rules (`29` rules across `9` categories), optional Tree-sitter CST engine ([treesitter_engine.py](../ctxproof/treesitter_engine.py)), multi-language lexical tokenizers ([lang_parsers.py](../ctxproof/lang_parsers.py)), Python AST & intraprocedural dataflow ([astpy.py](../ctxproof/astpy.py)), symbol map & token optimizer ([symbol_map.py](../ctxproof/symbol_map.py), [token_opt.py](../ctxproof/token_opt.py)), context rot & agent instruction validator ([context_rot.py](../ctxproof/context_rot.py), [instructions.py](../ctxproof/instructions.py)), natural-language claims, Stop hook, docs repair, and diff-scoped formatting ([nl_claims.py](../ctxproof/nl_claims.py), [hooks.py](../ctxproof/hooks.py), [doc_repair.py](../ctxproof/doc_repair.py), [diff_format.py](../ctxproof/diff_format.py)), agent verification engine ([agent.py](../ctxproof/agent.py)), structured test report verification ([test_evidence.py](../ctxproof/test_evidence.py)), policy evaluator ([policy.py](../ctxproof/policy.py)), execution security layer ([execsec.py](../ctxproof/execsec.py)), evidence manifests/signing/archive bundles ([evidence.py](../ctxproof/evidence.py), [signing.py](../ctxproof/signing.py), [archives.py](../ctxproof/archives.py)), and the read-only MCP stdio server ([mcp.py](../ctxproof/mcp.py)).

---

## 1. Security Goals & Protected Assets

| Asset | Security Goal |
|---|---|
| Operator workstation & CI runner | Untrusted repository content and untrusted `.zip` verification bundles cannot execute arbitrary commands, escape repository/destination bounds, unpack symlinks or zip-bombs, leak environment credentials, or inject terminal/markup/XML payloads |
| Repository & host credentials | Secrets in inspected diffs, files, environment variables, or test output must never be echoed into findings, logs, baselines, or manifests; private signing keys must never enter source control or telemetry |
| Policy & rule integrity | Untrusted `.ctxproof.toml` and `.ctxproof-contract.toml` inputs cannot silently weaken external operator-supplied policies or grant execution privileges; child policies (`extends`) cannot weaken parent constraints; optional Ed25519 policy signatures authenticate operator policies |
| Verification integrity & authenticity | Integrity checks (strict canonical JSON rejecting `NaN`/`Infinity`, SHA-256 digests, and `ctxproof-bundle-v1` archive checksums) detect corruption/tampering; cryptographic signatures (when configured with an explicit external trust store or public key) authenticate who signed an evidence manifest or policy |
| Evidence freshness & anti-replay | Reused, stale, replayed, contradictory, or cross-repository/cross-HEAD evidence manifests and duplicate/conflicting/fabricated test reports fail verification visibly |
| Process availability | Bounded memory, file sizes, lexer input lengths, nesting depth, archive entry/decompression bounds, graph size, MCP requests, and subprocess execution prevent unbounded resource exhaustion |
| Offline privacy | Core analysis, CLI, bundle verification, and MCP make zero network calls and collect zero telemetry |

---

## 2. Attacker Profiles & Assumptions

### Attacker Models
1. **Malicious or compromised repository contributor / AI coding agent output:** Controls repository files, commits, branch names, diffs, filenames, `.ctxproof.toml`, `.ctxproof-contract.toml`, `.gitmodules`, `.git/config`, symlinks/junctions, disguised comment/string payloads, vacuous tests or silent exception handlers, and generated test reports (including JUnit XML or TAP with duplicate/conflicting/inflated counts).
2. **Forged-evidence, replay, or malicious bundle attacker:** Attempts to alter manifest fields (including non-finite JSON values or contradictory claim/verdict entries), replay valid evidence from an older commit, different branch, or different repository, present an unsigned/untrusted manifest as verified, or supply a crafted `.zip` verification bundle containing zip-slip traversal entries, symlink members, duplicate names, spoofed uncompressed-size headers (zip-bombs), or an embedded attacker trust store.
3. **Policy-weakening contributor:** Attempts to override `--policy` constraints via repository `.ctxproof.toml` or bypass inherited parent policy protections via a child `extends` policy.
4. **Compromised local test script (`--run-checks`):** Attempts to spawn background processes, read environment secrets, mutate inspected repository files, leave stale test reports on disk, forge passing test output while exiting `0`, or exhaust CPU/memory/stdout.
5. **Misbehaving local MCP client:** Sends oversized JSON-RPC lines, deeply nested JSON, path-traversal arguments, or rapid scan/verification requests.

### Trusted Computing Base (Assumptions)
- The installed Python runtime, `git` binary, OS kernel, and optional `cryptography`, `tree_sitter`, or OS isolation binaries (`bwrap`, `firejail`, `podman`, `sandbox-exec`) are trusted and uncompromised.
- In signing workflows, private keys are generated, stored, and protected by the signer outside the repository.
- Where `--policy PATH`, `--trust-store PATH`, or `--public-key PATH` is supplied outside the repository (and outside untrusted archives) by an operator/CI system, those operator inputs are trusted.

---

## 3. Trust Boundaries

1. **Untrusted repository & untrusted `.zip` bundles -> `ctxproof` core scanner, parsers & archive verifier:** Every file, path, diff hunk, manifest, lockfile, contract, baseline, test report, local `.ctxproof.toml`, and `ctxproof-bundle-v1` archive is untrusted input. Trust stores and public keys are **never** auto-loaded from inside an inspected repository or untrusted `.zip` bundle.
2. **Trusted operator (`CLI`, external `--policy`, `extends` parent chain, `--trust-store`) -> Policy evaluator:** Operator policy takes strict precedence; repository config cannot disable mandatory rules, suppress forbidden findings, or enable command execution; child policies (`extends`) cannot weaken parent constraints; detached Ed25519 policy signatures (`ctxproof-policy-signature-v1`) bind policy bytes to trusted signers when enabled.
3. **Trusted operator (`--run-checks`, `--sandbox`) -> Execution security layer (`execsec`):** Commands run only when explicitly authorized; direct execution is restricted (env allowlist + secret strip + bounded capture), never mistaken for OS isolation unless an isolated sandbox backend succeeds.
4. **Signer private key -> External verifier trust store:** Integrity hashes detect edits; only verified Ed25519 signatures against non-revoked, unexpired external trusted public keys establish signer authenticity.
5. **MCP client -> `ctxproof mcp`:** Local stdio transport without auth; tools are strictly read-only, size-bounded, and fail closed on invalid parameters or policy blocks.

---

## 4. Threat Matrix (v2.3.0 Controls & Status)

| # | Threat Area | v2.1.0 Control | v2.2.0 / v2.3.0 Control & Verification Status |
|---|---|---|---|
| T1 | **Untrusted repositories & malicious AI-generated code** | Parsed as data only; Python AST `SEC001`/`SEC002`; per-rule isolation | **Implemented (v2.3.0):** Multi-language lexical tokenizers ([lang_parsers.py](../ctxproof/lang_parsers.py), `MAX_LEXER_CHARS = 512_000`) plus optional bounded Tree-sitter CST traversal ([treesitter_engine.py](../ctxproof/treesitter_engine.py)) strip comments/strings before pattern scanning (`SEC001`/`SEC002`) and symbol extraction; Python AST adds intraprocedural dataflow heuristic (`python_dataflow_hits`), silent broad/bare except detection (`AST003`), unreachable statement detection (`AST004`), and vacuous assertion detection (`TST004`); context rot rules (`ROT001`–`ROT004`) across `29` catalog rules |
| T2 | **Malicious task contracts, agent prose & forged claims** | Schema 1/2 TOML contracts, 15 claim kinds, `[scope]` enforcement | **Implemented (v2.3.0):** Adds normalized 7-state `VERIFICATION_STATES` (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`), per-claim `state`, `evidence_source`, `confidence_limitations`, and `remediation` in [agent.py](../ctxproof/agent.py), plus offline natural-language claim extraction ([nl_claims.py](../ctxproof/nl_claims.py)) that classifies subjective or unexecuted prose assertions strictly as `UNVERIFIABLE` |
| T3 | **Forged verification evidence & policy artifacts** | Canonical SHA-256 self-digest (`hmac.compare_digest`), optional Ed25519 evidence signatures | **Implemented:** Strict `canonical_json_bytes(..., allow_nan=False)` rejects `NaN`/`Infinity`; full `sha256:<64-hex>` SPKI fingerprints (`compute_key_fingerprint`); detached Ed25519 policy signatures (`ctxproof-policy-signature-v1\0`) in [signing.py](../ctxproof/signing.py); `_validate_v2_blocks` in [evidence.py](../ctxproof/evidence.py) rejects duplicate claim IDs or `verdict == "verified"` contradicting non-verified required claims |
| T4 | **Compromised test scripts (`--run-checks`) & execution isolation** | `execsec.py`: `shell=False`, env allowlist, secret stripping, process-tree kill, 512 KiB capture caps, Linux `bwrap`/`firejail`, fail-closed `--require-sandbox` | **Implemented:** Adds Windows Job Objects (`windows-job-object`, labeled `resource-bounded`, never advertised as an OS sandbox), POSIX `resource.setrlimit` CPU/memory bounds, rootless `podman` and macOS `sandbox-exec` probes, `doctor --sandbox`, and fail-closed `--require-sandbox` |
| T5 | **Untrusted Git configuration** | Isolated `GIT_CONFIG_GLOBAL=devnull`, `GIT_CONFIG_NOSYSTEM=1`, `core.fsmonitor=false`, `diff.external=`, `protocol.file.allow=never`, bare-repo block, submodule states | **Implemented (unchanged from v2.1.0):** Hardened read-only wrapper in [gitio.py](../ctxproof/gitio.py) with validated ref args (`--end-of-options`) and 60s timeout |
| T6 | **Malicious filenames & terminal/markup injection** | `clean_inline`, Markdown `_md_table_code`, HTML escaping (no scripts), ElementTree XML, SARIF URI quoting | **Implemented (unchanged from v2.1.0):** All renderers in [render.py](../ctxproof/render.py) and [textsafe.py](../ctxproof/textsafe.py) sanitize untrusted inputs |
| T7 | **Symlinks, junctions & filesystem traversal** | `repo_path`, `O_NOFOLLOW`/`S_ISREG`, UNC/DOS device guards, junctions, case/Unicode NFC collision checks | **Implemented:** Preserved in [paths.py](../ctxproof/paths.py) and extended to zip archives in [archives.py](../ctxproof/archives.py) |
| T8 | **Unauthorized file access & TOCTOU races** | `O_NOFOLLOW`, inode/size check before/after open, atomic `mkstemp` + `os.replace`, pre/post state guard in `evidence create --run-checks` | **Implemented:** Preserved across [paths.py](../ctxproof/paths.py) and [evidence.py](../ctxproof/evidence.py); bundle extraction enforces post-resolution `os.path.commonpath` checks |
| T9 | **Dependency & supply-chain compromise** | Zero mandatory deps, `DEP001`, `DEP002`, CycloneDX SBOM | **Implemented:** Added `blocked_packages` and `allowed_package_sources` policy controls on added manifest lines in [policy.py](../ctxproof/policy.py); optional `tree_sitter` detection via `importlib.util.find_spec` without adding core dependencies |
| T10 | **Malicious MCP requests** | 6 read-only tools, 1 MiB line cap, JSON depth 64, arg bounds, `notifications/cancelled`, secret redaction | **Implemented (v2.3.0):** Expanded to **14 read-only tools** (adding `ctxproof_verify_contract`, `ctxproof_sandbox_status`, `ctxproof_policy_status`, `ctxproof_symbol_map`, `ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`, `ctxproof_verify_nl_claims`), all strictly passive (`run_checks=False`), size/depth-bounded, and error-redacted |
| T11 | **Resource exhaustion (files, XML, AST, lexer, graph)** | Centralized `ResourceBudget`, `coverage_complete`, XXE-blocked XML | **Implemented:** Lexer bounded by `MAX_LEXER_CHARS = 512_000`; zip bundles bounded by `max_entries=256`, `max_entry_bytes=8 MiB`, `max_total_bytes=32 MiB`, `max_compression_ratio=100.0` |
| T12 | **Concurrent repository modifications** | Pre/post state verification in `evidence create --run-checks` | **Implemented:** Unchanged; stale test report detection also compares pre/post `mtime_ns` and SHA-256 of `report_path` |
| T13 | **Environment variable leakage & credential exposure** | Env allowlist + `*TOKEN*`/`*SECRET*` strip, test output redaction, no-echo `SP001`–`SP003` | **Implemented:** `execsec.redact_secrets` strips secret env literals, PEM blocks, and token patterns across captured execution outputs, MCP error responses, and `cli._fail()` error diagnostics (`--debug`) |
| T14 | **Evidence replay & substitution** | Schema 2 state binding (`repository.identity`, `tree`, `submodules`, `policy_digest`, `challenge_nonce`) | **Implemented:** Preserved in [evidence.py](../ctxproof/evidence.py) and portable offline verification bundles ([archives.py](../ctxproof/archives.py)) |
| T15 | **Policy tampering & inheritance weakening** | External `--policy` outside repo root, config/baseline ceiling | **Implemented:** `extends` inheritance (`_MAX_INHERITANCE_DEPTH = 4`, cycle detection) with `_merge_policies` rejecting weakening conflicts; detached Ed25519 policy signatures (`require_policy_signature`) |
| T16 | **Compromised verification environments** | Signed evidence + `execution_metadata` & `sandbox_backends` provenance | **Implemented:** Schema 2 `analyzers` records `syntax_aware` and `optional_parsers.tree_sitter` status alongside platform and sandbox provenance |
| T17 | **Malicious `.zip` bundles & untrusted trust-store injection** | Not applicable in v2.1.0 (no bundle format) | **Implemented:** [archives.py](../ctxproof/archives.py) (`ctxproof-bundle-v1`) blocks zip-slip paths, symlinks (`stat.S_IFLNK`), duplicate entries, spoofed uncompressed headers (streaming byte counter), and compression ratio bombs; `verify_verification_bundle` **never** auto-loads a trust store from inside an untrusted archive |
| T18 | **Duplicate, conflicting, or fabricated test reports** | Basic count checks, empty suite, stale report, exit-0 vs failed report | **Implemented:** [test_evidence.py](../ctxproof/test_evidence.py) flags `duplicate_cases`, `conflicting_cases` (same test name with divergent outcomes), `attribute_mismatch` (declared suite/plan totals vs recorded cases), and arithmetic `count_mismatch` |
| T19 | **Poisoned agent instructions, infinite hook loops & unsafe repair/format writes** | N/A before v2.3.0 | **Implemented (v2.3.0):** [instructions.py](../ctxproof/instructions.py) (`INS001`–`INS006`) flags embedded secrets and dangerous directives across agent rules without executing them; [hooks.py](../ctxproof/hooks.py) stores out-of-repo session block counters (`--max-blocks`) and redacts emitted reasons; [doc_repair.py](../ctxproof/doc_repair.py) and [diff_format.py](../ctxproof/diff_format.py) default strictly to `--dry-run` / `--check`, require explicit `--apply` with `repo_path` containment, and gate external formatters behind `--allow-tools` + active execution policy |

---

## 5. What CTXPROOF Can and Cannot Protect Against

### Can Protect Against (Within Scope)
- Accidental secrets (`SP001`–`SP003`), dangerous calls (`SEC001`), disabled TLS (`SEC002`), silent broad/bare except handlers and unreachable code (`AST003`–`AST004`), syntax errors (`AST001`), mutable defaults (`AST002`), skipped or vacuous tests (`TST003`–`TST004`), conflict markers (`QLT001`), and doc/dependency drift (`DOC001`–`DOC005`, `DEP001`–`DEP002`) in reviewed diffs.
- Comment/string false positives in lexed languages (`lang_parsers.py`) and intraprocedural unvalidated input-to-sink patterns in Python (`astpy.python_dataflow_hits`).
- Trivial agent false-completion claims (`file_exists`, `symbol_defined`, `scope_respected`, `api_compatible`, `no_findings`) and ambiguous verification states (`VERIFICATION_STATES`).
- Empty, stale, duplicate-case, conflicting-case, or arithmetically inconsistent structured test reports (`JUnit XML`, `TAP`, `unittest`, `pytest`).
- Zip-slip path traversal, embedded symlink members, duplicate member names, spoofed-header zip-bombs, and embedded trust-store injection inside offline `ctxproof-bundle-v1` archives.
- Repository config or child-policy (`extends`) attempts to weaken mandatory operator `--policy` constraints, plus tampering with signed policies or manifests when Ed25519 verification is enforced against an explicit external trust store.
- Terminal escape injection, Markdown/HTML/JUnit XSS/XML injection, DTD/XXE XML bombs, symlink/junction escapes, and git option injection.

### Cannot Protect Against (Out of Scope / Inherent Limits)
- Compromise of the host OS kernel, Python interpreter, `git` binary, or external sandbox runtime (`bwrap`, `firejail`, `podman`, `sandbox-exec`).
- Whole-program interprocedural taint/dataflow, dynamic metaprogramming (`getattr`/reflection/eval strings), macro expansion (`C`/`Rust`), or full compiler type-checking; [lang_parsers.py](../ctxproof/lang_parsers.py) is lexical/syntactic outside Python AST and explicitly records per-language limitations.
- Adversarial test suites intentionally written to perform no real behavioral test while returning consistent passing exit codes and valid structured counts.
- Side effects from `--run-checks` commands when executed *without* an isolated OS sandbox backend (for example `restricted-direct` or `windows-job-object` `resource-bounded` processes on hosts lacking kernel namespace isolation).
- Private key compromise outside CTXPROOF prior to revocation in operator trust stores, or weak/permissive policies authored by the operator.
- Local concurrent writers racing directory trees during read-only scans outside `O_NOFOLLOW`/inode checks and `evidence create --run-checks` pre/post state verification.

---

## 6. Explicit Non-Claims

- Unsigned SHA-256 evidence manifests and unsigned `ctxproof-bundle-v1` checksums verify byte integrity only; they **never** prove signer authenticity or authorship.
- A valid Ed25519 signature verifies signer integrity over the recorded bytes; it does **not** make `failed`, `INCONCLUSIVE`, or `UNVERIFIABLE` claims true, nor does it bypass staleness or replay checks.
- `shell=False` and environment allowlisting are **restricted execution**, not an OS isolation sandbox.
- A clean static scan or `VERIFIED` contract verdict is deterministic evidence over checked rules and claims—not a formal proof of runtime security or defect freedom.
- Resource truncation (`coverage_complete: false`) or missing optional analyzers (`cryptography`, `tree_sitter`, OS sandbox backends) fail closed or reduce visibility rather than converting unknown areas into `PASS` or `VERIFIED`.
