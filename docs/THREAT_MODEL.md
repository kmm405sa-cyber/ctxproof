# Threat Model

Version: 2.1.0 baseline & target threat model (`release/v2.1.0`).  
Methodology: Asset-centric STRIDE/trust-boundary analysis tailored to offline static verification, agent contract evaluation, constrained execution, and cryptographic evidence verification.

Scope: `ctxproof` CLI, analyzer rules, agent verification engine, policy evaluator, execution security layer, evidence manifest/signing tools, and the read-only MCP stdio server when executed against untrusted repositories.

---

## 1. Security Goals & Protected Assets

| Asset | Security Goal |
|---|---|
| Operator workstation & CI runner | Untrusted repository content cannot execute arbitrary commands, escape repository bounds, leak environment credentials, or inject terminal/markup/XML payloads |
| Repository & host credentials | Secrets in inspected diffs, files, environment variables, or test output must never be echoed into findings, logs, baselines, or manifests; private signing keys must never enter source control or telemetry |
| Policy & rule integrity | Untrusted `.ctxproof.toml` and `.ctxproof-contract.toml` inputs cannot silently weaken external operator-supplied policies or grant execution privileges |
| Verification integrity & authenticity | Integrity detects corruption/tampering; cryptographic signatures (when configured with a trusted public key) authenticate who signed an evidence manifest |
| Evidence freshness & anti-replay | Reused, stale, replayed, or cross-repository/cross-HEAD evidence manifests fail verification visibly |
| Process availability | Bounded memory, file sizes, nesting depth, graph size, MCP requests, and subprocess execution prevent unbounded resource exhaustion |
| Offline privacy | Core analysis, CLI, and MCP make zero network calls and collect zero telemetry |

---

## 2. Attacker Profiles & Assumptions

### Attacker Models
1. **Malicious or compromised repository contributor / AI coding agent output:** Controls repository files, commits, branch names, diffs, filenames, `.ctxproof.toml`, `.ctxproof-contract.toml`, `.gitmodules`, `.git/config`, symlinks/junctions, and generated test reports.
2. **Forged-evidence / replay attacker:** Attempts to alter manifest fields, replay valid evidence from an older commit, different branch, or different repository, or present an unsigned/untrusted manifest as verified.
3. **Compromised local test script (`--run-checks`):** Attempts to spawn background processes, read environment secrets, mutate inspected repository files, forge passing test output, or exhaust CPU/memory/stdout.
4. **Misbehaving local MCP client:** Sends oversized JSON-RPC lines, deeply nested JSON, path-traversal arguments, or rapid scan requests.

### Trusted Computing Base (Assumptions)
- The installed Python runtime, `git` binary, OS kernel, and optional `cryptography` library / sandbox backend binaries are trusted and uncompromised.
- In signing workflows, private keys are generated, stored, and protected by the signer outside the repository.
- Where `--policy PATH` or `--trust-store PATH` is supplied outside the repository by an operator/CI system, those operator inputs are trusted.

---

## 3. Trust Boundaries

1. **Untrusted repository -> `ctxproof` core scanner & parsers:** Every file, path, diff hunk, manifest, lockfile, contract, baseline, and local `.ctxproof.toml` is untrusted input.
2. **Trusted operator (`CLI`, `--policy`, `--trust-store`) -> Policy evaluator:** Operator policy takes strict precedence; repository config cannot disable mandatory rules, suppress forbidden findings, or enable command execution.
3. **Trusted operator (`--run-checks`, `--sandbox`) -> Execution security layer (`execsec`):** Commands run only when explicitly authorized; direct execution is restricted (env allowlist + secret strip + bounded capture), never mistaken for full OS sandboxing unless an isolated sandbox backend succeeds.
4. **Signer private key -> Verifier trust store:** Integrity hashes detect edits; only verified signatures against non-revoked trusted public keys establish signer authenticity.
5. **MCP client -> `ctxproof mcp`:** Local stdio transport without auth; tools are strictly read-only, size-bounded, and fail closed on invalid parameters or policy blocks.

---

## 4. Threat Matrix (Coverage, Mitigations & Target Controls)

| # | Threat Area | Current v2.0.0 Control | v2.1.0 Hardening Target (Phase 1-3) |
|---|---|---|---|
| T1 | **Untrusted repositories & malicious AI-generated code** | Parsed as data only; no imports/exec of repo code; `--no-ext-diff --no-textconv` | Add Python AST checks for `SEC001`/`SEC002`, supply-chain checks (`DEP002`), per-rule error isolation |
| T2 | **Malicious task contracts & forged agent claims** | Strict TOML schema 1, required claims, deterministic checks (`unverified` for unsupported) | Contract execution separated from contract text via trusted `--policy`, scope/forbidden path enforcement, optional contract signatures |
| T3 | **Forged verification evidence** | Canonical SHA-256 self-digest (`hmac.compare_digest`), invalid verdict hidden | Optional Ed25519 signatures (via PyCA `cryptography`), key IDs, domain separation, revocation/rotation, explicit integrity vs authenticity states |
| T4 | **Compromised test scripts (`--run-checks`)** | Disabled by default; `shell=False`, 1-300s timeout, DEVNULL output, repo mutation guard in `evidence create` | Centralized `execsec`: env allowlist, secret scrubbing, process-tree kill on timeout, bounded redacted output, structured test report verification, optional sandbox backends (fail-closed) |
| T5 | **Untrusted Git configuration** | Sanitized `GIT_*` env vars, `--no-ext-diff`, `--no-textconv`, `--no-color`, `--end-of-options` | Isolate `GIT_CONFIG_GLOBAL=devnull`, `GIT_CONFIG_NOSYSTEM=1`, `-c core.fsmonitor=false`, `-c core.hooksPath` safe override; classify bare/shallow/worktree/submodules |
| T6 | **Malicious filenames & terminal/markup injection** | `clean_inline` strips C0/C1/Cf/Cs; Markdown/HTML/JUnit/SARIF escape; URI quoting | Fix GFM pipe escaping inside table code spans (`_md_table_code`), normalize empty/zero line fields, distinguish HTML severity badges |
| T7 | **Symlinks, junctions & filesystem traversal** | `repo_path` resolves real paths under root; escaping links skipped; `worktree_digest` does not follow links | Add explicit checks for UNC paths, Windows device paths/names, junctions/reparse points, special files (`stat.S_ISREG` / FIFO/socket rejection), case/Unicode path collisions, `O_NOFOLLOW` where supported |
| T8 | **Unauthorized file access & TOCTOU races** | Atomic `mkstemp` + `os.replace` writes; containment checks before reads | Safe descriptor checks (`S_ISREG`), `O_NOFOLLOW` guarded reads, pre/post state verification |
| T9 | **Dependency & supply-chain compromise** | Zero mandatory runtime deps; pinned action SHAs; `DEP001` lockfile drift | Manifest URL/unpinned dependency risk checks (`DEP002`), CycloneDX SBOM generation, strict `[signing]` optional isolation |
| T10 | **Malicious MCP requests** | Read-only tool allowlist, `additionalProperties: false`, type checks, pre-init guard | Per-message byte cap (`readline` bound), JSON nesting depth limit, `notifications/cancelled` handling, secret redaction |
| T11 | **Resource exhaustion (files, XML, AST, graph)** | 2 MiB read cap, 1 MiB config/contract, 4 MiB evidence, 8 MiB baseline, 64 MiB git output | Centralized `ResourceBudget` tracking total bytes/files/graph/AST complexity, DTD/entity-rejecting XML parser, `coverage_complete` flag so truncated runs never claim full pass |
| T12 | **Concurrent repository modifications** | Pre/post state check in `evidence create --run-checks` | Extend state stability verification across `verify` / `evidence create`, emit explicit `inconclusive`/`stale` on mid-run changes |
| T13 | **Environment variable leakage & credential exposure** | Secret rule messages hide values; `SP002` avoids reading sensitive file bytes; baselines omit source lines | Strict subprocess env allowlist + explicit `*TOKEN*`/`*SECRET*`/`*KEY*`/`*PASSWORD*` stripping in `execsec`; test output secret redaction; cache poisoning prevention |
| T14 | **Evidence replay & substitution** | Binds `head`, `worktree_digest`, `diff_sha256`, `contract.sha256` | Evidence v2 binds `repository` identity, `git_tree`, `submodules`, `policy_digest`, `rules_digest`, analyzer versions, optional `challenge_nonce`, and separates deterministic core from volatile metadata |
| T15 | **Policy tampering** | Strict TOML key rejection | External `--policy` hierarchy preventing repo config/contract overrides, detecting forbidden rule disablement/suppressions |
| T16 | **Compromised verification environments** | Inherent limit; OS/Python/git trusted | Signed evidence + explicit `execution_metadata` & `sandbox_backend` provenance distinguish trusted CI/isolated runs from unverified developer hosts |

---

## 5. What CTXPROOF Can and Cannot Protect Against

### Can Protect Against (Within Scope)
- Accidental secrets, unsafe APIs, disabled TLS, syntax errors, conflict markers, and stale docs slipping silently into reviewed diffs.
- Trivial agent false-completion claims (`file_exists`, missing symbols, unchanged files, untouched docs, failing active rules).
- Empty or failing test suites pretending to succeed when structured test evidence is verified.
- Accidental corruption or uncoordinated edits to evidence manifests (`sha256` integrity) and forgery without a trusted signing key (when cryptographic signatures + trust policy are enforced).
- Evidence reuse after code, contract, or policy edits (`stale` / `mismatch`).
- Terminal escape injection, Markdown/HTML/JUnit XSS/XML injection, DTD/XXE XML bombs, symlink escapes, and git option injection.

### Cannot Protect Against (Out of Scope / Inherent Limits)
- Compromise of the host OS kernel, Python interpreter, or `git` executable itself.
- Business-logic flaws, semantic vulnerabilities outside rule patterns/Python AST, obfuscated secrets, or adversarial test suites written intentionally to lie while returning valid test counts.
- Execution side effects when `--run-checks` is invoked *without* an isolated OS sandbox backend (for example direct execution on a host lacking `bubblewrap`/sandbox isolation).
- Private key theft outside CTXPROOF: if an attacker compromises a maintainer signing key before revocation, signatures created with that key verify until revoked in trust policies.
- Complete multi-language semantic or taint/data-flow proof (non-Python languages are strictly `line-pattern` text analyzers).

---

## 6. Explicit Non-Claims

- Unsigned SHA-256 evidence manifests **never** prove authenticity or authorship.
- A valid cryptographic signature verifies signer integrity over the recorded bytes; it does **not** make `failed` or `unverified` claims true.
- `shell=False` and environment allowlisting are **restricted execution**, not an isolation sandbox.
- Coverage truncation or unavailable analyzers reduce coverage visibility rather than converting unknown areas into `PASS`.
