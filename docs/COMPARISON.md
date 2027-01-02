# Tool Comparison

`ctxproof` overlaps partially with linters, SAST scanners, secret detectors, policy engines, and provenance frameworks, while serving a different primary workflow: **offline, diff-scoped verification of code changes against repository context, task contracts, and state-bound evidence**.

Most tools listed below are **complementary** to `ctxproof` rather than drop-in replacements. Running a fast linter or SAST scanner alongside `ctxproof` covers deeper language-specific rules, full-history secret audits, or runtime policy evaluation that `ctxproof` intentionally leaves out of scope.

---

## Capability matrix

| Dimension | `ctxproof` (`v2.3.1`) | Linters (Ruff, ESLint) | SAST & Secret Scanners (Semgrep, Bandit, Gitleaks, TruffleHog, detect-secrets) | Policy Engines (OPA / Conftest) | Provenance & Attestation (in-toto, Sigstore) |
|---|---|---|---|---|---|
| **Offline operation** | Yes. Zero network calls in core, CLI, and MCP (`dependencies = []`). | Yes (Ruff, ESLint run locally offline once installed). | Mixed. Bandit, Ruff, Gitleaks, detect-secrets run offline; Semgrep OSS runs offline with local rulesets (`--metrics=off`), while registry pulls (`p/...`) fetch rules online; TruffleHog `--no-verification` runs offline, default mode verifies live APIs online. | Yes (`opa eval` / `conftest` run offline on local Rego + data). | Mixed. `in-toto` layout/link verification works offline; Sigstore default keyless Cosign flow uses online Fulcio/Rekor OIDC & transparency logs (supports offline verification with pre-fetched bundles/trust roots). |
| **Determinism** | Deterministic ordering, fingerprints, risk scores, token-budget packing, verification states, and canonical SHA-256 digests (`allow_nan=False`). | Deterministic on a fixed tool/config version. | Deterministic under pinned versions and offline configs (online live-secret verification in TruffleHog depends on external API responses). | Deterministic for pure Rego policies (unless calling non-deterministic builtins like `time.now_ns` / `http.send`). | Deterministic verification over pinned layouts, public keys, and transparency inclusion proofs. |
| **Primary verification scope** | Git diff vs repository context (29 rules across secrets, docs/link drift, context rot `ROT001`–`ROT004`, tests, Python AST/hygiene, dependencies, repo), agent instructions (`INS001`–`INS006`), symbol map (`ctxproof map`), token optimization (`ctxproof context`), TOML & NL task contracts (`UNVERIFIABLE` guards), Stop hook, dry-run docs repair, diff-scoped format, and state-bound evidence. | Single-language syntax, style, bug patterns, and auto-fixable lints across files or whole projects. | Deeper language-specific security patterns/taint (Semgrep, Bandit) or full-repo / full-commit-history secret detection (Gitleaks, TruffleHog, detect-secrets). | General-purpose declarative policy (`Rego`) over arbitrary structured JSON/YAML/HCL/Terraform/K8s inputs. | Supply-chain step integrity, SLSA/build provenance, artifact signing, and transparency-logged attestations. |
| **Evidence integrity & authenticity** | Schema 2 manifests binding `HEAD`, tree, submodules, worktree digest, diff, contract, policy digest, nonces; optional Ed25519 signatures + external trust stores + `ctxproof-bundle-v1` archives. | Report outputs (`json`/`sarif`), no built-in state-bound or signed evidence manifests. | Report outputs (`json`/`sarif`), no change-contract binding or native cryptographic evidence manifests. | Decision output / signed policy bundles (`opa build`), does not bind repository git worktrees or diff claims. | Core focus: cryptographic DSSE/in-toto envelopes, Rekor transparency logs, X.509/OIDC or key-based provenance. |
| **Policy enforcement** | External `--policy PATH` (refused in-repo), `extends` inheritance with non-weakening conflict rejection, detached Ed25519 policy signatures, package/scope/coverage/test gates. | Project-local `pyproject.toml` / `ruff.toml` / `eslint.config.*` (lives inside repo; CI must isolate config if untrusted). | Rule configs/baselines (`.semgrep.yml`, `.gitleaks.toml`, `.secrets.baseline`) typically live inside the repo unless overridden by CI args. | Expressive Rego policies over arbitrary schemas; can be stored externally from target repos. | Layout & verification policies specify authorized functionaries and step constraints. |
| **Language analysis depth** | Python `ast` (syntax, security nodes with alias tracking, mutable defaults, signatures, API compat, silent excepts, dead code, intraprocedural taint helper); stdlib lexical tokenizers (`ctxproof-lexer-v1`) for 15 non-Python languages + optional Tree-sitter CST parsers (`ctxproof[parsers]`, 14 grammars); other files explicitly labeled `line-pattern`. | Deep per-language AST, control-flow, and (for TypeScript-ESLint with type services) type-checked linting. | Bandit: full Python AST + plugin ecosystem. Semgrep: multi-language generic/Tree-sitter AST and inter-file/taint features (engine/edition dependent). Gitleaks/TruffleHog/detect-secrets: entropy + regex + provider detectors across git history. | Parses structured data (`JSON`, `YAML`, `TOML`, `HCL`), not source-code ASTs natively. | Inspects artifact digests, build metadata, and predicates rather than source ASTs. |
| **Runtime dependencies** | **Zero** mandatory runtime dependencies (Python 3.11+ stdlib + `git`); optional `cryptography>=42.0` (`[signing]`), `tree-sitter>=0.22` (`[parsers]`), `tiktoken>=0.7` (`[tokens]`), and PyInstaller standalone binary option. | Single native binary (`ruff` in Rust) or Node.js runtime + npm dependency tree (`eslint`). | Standalone Go binaries (`gitleaks`, `trufflehog`) or Python/OCaml runtimes with package dependency trees (`bandit`, `detect-secrets`, `semgrep`). | Standalone Go binary (`opa` / `conftest`). | Go binaries / Python packages with cryptographic & OIDC/TUF dependencies (`cosign`, `in-toto`). |

---

## Complementary tools vs. alternatives

### 1. Linters and Formatters (`Ruff`, `ESLint`)
- **Role relative to `ctxproof`:** **Complementary.**
- **Where Ruff / ESLint excel:** Ruff executes in tens of milliseconds across large Python codebases, includes hundreds of style/bugbear/security/import rules, and provides safe auto-fixes. ESLint (especially with `typescript-eslint`) provides deep JS/TS AST and optional type-aware rules.
- **Where `ctxproof` differs:** `ctxproof` checks cross-artifact consistency that single-language linters do not evaluate—such as whether changed code updated documentation (`DOC002`–`DOC005`), broke relative Markdown links (`DOC001`), deleted or added test files matching changed source modules (`TST001`–`TST002`), modified lockfiles without manifests (`DEP001`), or satisfied a declarative agent task contract (`agent verify`).

### 2. SAST & Secret Scanners (`Semgrep`, `Bandit`, `Gitleaks`, `TruffleHog`, `detect-secrets`)
- **Role relative to `ctxproof`:** **Complementary** (overlapping on added-line secrets and common Python security sinks).
- **Where specialized scanners excel:**
  - **Gitleaks / TruffleHog / detect-secrets:** Scan full Git commit history (not only the current diff/worktree), cover larger provider pattern catalogs, and (in TruffleHog's online mode) test whether credentials are live.
  - **Semgrep / Bandit:** Provide broader language coverage (Semgrep) and richer Python vulnerability rule catalogs (Bandit), plus Semgrep's pattern-matching DSL and multi-file/taint capabilities.
- **Where `ctxproof` differs:** `ctxproof` checks secrets, dangerous APIs, and TLS bypasses strictly in added diff lines as part of a single zero-dependency pre-review gate alongside doc/test/hygiene/contract checks, avoiding external runtimes or internet access. It does **not** scan prior Git history or maintain a CVE advisory feed.

### 3. Policy Engines (`Open Policy Agent (OPA)` / `Conftest`)
- **Role relative to `ctxproof`:** **Complementary** (OPA can even consume `ctxproof check --format json` or `evidence.json` as input).
- **Where OPA excels:** General-purpose, Turing-complete declarative policy evaluation (`Rego`) across Kubernetes manifests, Terraform plans, CI metadata, API authorization, and custom organizational rules.
- **Where `ctxproof` differs:** `ctxproof` ships a fixed, purpose-built TOML policy schema (`ctxproof/policy.py`) specifically guarding repository verification runs—blocking in-repo `.ctxproof.toml` weakening, enforcing non-weakening `extends` inheritance, gating `--run-checks` execution, and binding policy digests into signed evidence manifests without requiring teams to author Rego policies.

### 4. Provenance & Attestation Frameworks (`in-toto`, `Sigstore`)
- **Role relative to `ctxproof`:** **Complementary.**
- **Where in-toto / Sigstore excel:** Build and artifact supply-chain provenance (`SLSA`), keyless OIDC workload identity (Fulcio), public tamper-evident transparency logs (Rekor), and multi-step CI/CD pipeline attestations.
- **Where `ctxproof` differs:** `ctxproof` focuses on **pre-merge / working-tree change verification** (including uncommitted agent edits) rather than release artifact provenance. Its schema 2 evidence manifests bind local Git state, contracts, scan summaries, and structured test reports with optional offline Ed25519 signatures and `ctxproof-bundle-v1` archives, requiring no OIDC provider or external transparency log.

---

## Reproducible local comparison harness (`scripts/compare_tools.py`)

This repository includes an offline, synthetic comparison script ([scripts/compare_tools.py](../scripts/compare_tools.py)) that constructs two disposable Git repositories (`secrets`: 8 positive credential cases + 2 placeholder controls; `pysec`: 6 positive Python security cases + 1 syntax error + 2 clean controls) and runs `ctxproof` alongside optional installed tools.

The archived run in [docs/engineering/comparison-results.json](engineering/comparison-results.json) was recorded on `2027-01-01` on `Windows-10-10.0.26300-SP0` (Python `3.11.1`, `3` runs per tool) comparing **`ctxproof 2.0.0`** against `gitleaks 8.30.1`, `trufflehog 3.101.0`, `detect-secrets 1.5.0`, `bandit 1.9.4`, `ruff 0.17.8`, and `semgrep 1.190.0` (`--config p/security-audit`):

### Synthetic Secrets Corpus (8 positive cases, 2 placeholder controls)

| Tool | Positive Detected | Control Cases Flagged | Median Time (ms) | Notes from recorded run |
|---|---|---|---|---|
| `ctxproof` (`2.0.0`) | `8 / 8` | `0` (`{}`) | `451.4` | Checked `SP001`/`SP003` over diff vs base commit |
| `gitleaks` (`8.30.1`) | `7 / 8` | `0` (`{}`) | `403.3` | Missed `db_url_credentials` under default rules; scans git history |
| `detect-secrets` (`1.5.0`) | `7 / 8` | `2` (`placeholder_config`, `placeholder_url`) | `2,178.4` | Missed `slack_webhook`; flagged placeholder controls |
| `trufflehog` (`3.101.0`) | `5 / 8` | `1` (`placeholder_url`) | `853.1` | Run with `--no-verification` on filesystem snapshot |

### Synthetic Python Security Corpus (6 overlap cases + 1 syntax error + 2 controls)

| Tool | Positive Detected | Control Flagged | Syntax Error Case | Median Time (ms) | Notes from recorded run |
|---|---|---|---|---|---|
| `ruff` (`0.17.8`) | `6 / 6` | `0` | Reported `invalid-syntax` | `27.2` | `--isolated --select S,B006`; significantly lower latency than Python-based tools |
| `ctxproof` (`2.0.0`) | `6 / 6` | `0` | Reported `AST001` | `449.2` | `SEC001`, `SEC002`, `AST002`, `AST001` |
| `bandit` (`1.9.4`) | `5 / 6` | `0` | Recorded parse error (`all_parse_errors`) | `221.0` | Missed `mutable_default` (lint rule, outside Bandit's security scope) |
| `semgrep` (`1.190.0`) | `4 / 6` | `0` | Not reported (`[]`) | `2,928.8` | `--config p/security-audit`; missed `yaml_load_unsafe` and `mutable_default` under that ruleset |

**Important caveats on this comparison:**
1. The corpus is tiny and synthetic (`8` secret files, `9` Python files) designed specifically around overlapping basic cases—it does **not** measure recall across full real-world repositories, multi-file taint flows, git-history scanning, or complex language ecosystems where Ruff, Semgrep, Bandit, Gitleaks, or TruffleHog cover thousands of cases `ctxproof` does not check.
2. The recorded JSON reflects `ctxproof 2.0.0` (`v2.2.0`–`v2.3.1` add lexical comment/string stripping via [lang_parsers.py](../ctxproof/lang_parsers.py), optional Tree-sitter CST parsers via [treesitter_engine.py](../ctxproof/treesitter_engine.py), rules `AST003`, `AST004`, `TST004`, `ROT001`–`ROT004`, and multi-tokenizer exact byte/BPE tracking; see [INDEPENDENT_BENCHMARKS.md](engineering/INDEPENDENT_BENCHMARKS.md) for `v2.3.1` external repository measurements).
3. Latency depends heavily on process startup (`python -m ctxproof` vs native Rust/Go binaries like `ruff` and `gitleaks`) and ruleset size (`semgrep`).

Reproduce locally with whichever tools are installed on your system:

```bash
python scripts/compare_tools.py --output scratch/compare.json
```
