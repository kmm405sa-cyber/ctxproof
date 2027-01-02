# Migration Guide

This guide covers upgrading safely across `ctxproof` 2.x releases while
preserving backward compatibility for existing workflows, configurations, and
contracts.

---

## Migrating from CTXPROOF v2.3.0 to v2.3.1

`ctxproof` v2.3.1 is a drop-in patch release preserving full compatibility with v2.3.0 configs, contracts, schemas, and exit codes:

1. **Exact byte & optional BPE token measurement in `ctxproof context` (`pack`):**
   - `optimize_context` continues defaulting to `tokenizer="chars-per-4"` (`Dependencies = []`) so existing CLI calls keep working offline with zero extra packages.
   - Outputs now include exact model-agnostic UTF-8 byte counters (`baseline_bytes`, `optimized_bytes`, `saved_bytes`, `byte_reduction_percent`), a calibrated zero-dep `--tokenizer code-aware` mode, explicit cross-model variance disclaimers (`estimator_note`), and exact BPE support (`o200k_base`, `cl100k_base`, `p50k_base`, or offline-safe `auto`) via `pip install "ctxproof[tokens]"`.
2. **Independent external OSS benchmarks (`docs/engineering/INDEPENDENT_BENCHMARKS.md`):**
   - Added [`scripts/benchmark_independent.py`](../scripts/benchmark_independent.py) measuring cold/warm latency, peak heap, byte reduction, and exact `tiktoken` savings across 5 pinned external open-source repos (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, `BurntSushi/ripgrep`).

---

## Migrating from CTXPROOF v2.2.0 to v2.3.0

`ctxproof` v2.3.0 is a non-breaking additive feature release. Existing CLI
commands, `.ctxproof.toml` schema `1`/`2`, contracts schema `1`/`2`, report JSON
schema `2`, evidence manifests (`schema = 1` and `2`), `ctxproof-bundle-v1`
archives, external policies, and exit codes (`0`/`1`/`2`) remain compatible.

Review these additive changes when updating CI gates or integrations:

### 1. Four new deterministic rules (`ROT001`–`ROT004` — 29 rules total)

`ctxproof` now ships **29 rules** (up from 25 in v2.2.0) under a new `rot` category
(`Context rot & stale state`):

| Rule | Severity | Scope |
|---|---|---|
| `ROT001` | `warning` | Stale repository file path references in changed docs or agent instructions |
| `ROT002` | `warning` | Removed/renamed symbol mentions or signature arity mismatches in docs/instructions |
| `ROT003` | `info` | Stale `package.json`/`Makefile` script references or explicit version pin drift |
| `ROT004` | `warning` | Contradictory tool/runner/workflow directives across docs and instructions |

- Under `default` (`fail_on = "error"`), `ROT001`–`ROT004` do not cause exit `1` unless
  running `--profile strict` or `--fail-on warning`.
- Focused profiles (`security`, `lightweight`) automatically exclude `ROT*` checks.
- Scripts checking `ctxproof rules --json` count should update `25` -> `29`.

### 2. Expanded MCP server (`14` read-only tools)

`ctxproof mcp` adds 5 strictly read-only tools (`ctxproof_symbol_map`,
`ctxproof_optimize_context`, `ctxproof_context_rot`, `ctxproof_validate_instructions`,
and `ctxproof_verify_nl_claims`) alongside the 9 existing tools (`14` total).

### 3. Read-only defaults for repair & formatting subcommands

- `ctxproof docs repair` defaults to `--dry-run` preview (`--apply` required to write).
- `ctxproof format` defaults to `--check` (`builtin` offline normalizer); external
  formatters require explicit `--allow-tools` and permitting execution policy.

### 4. `ctxproof[parsers]` Tree-sitter runtime detection

When `tree_sitter >= 0.22` and compatible per-language grammar packages are installed,
`ctxproof` upgrades eligible languages cleanly to `ast-aware` (`tree-sitter-<lang>`);
without them, behavior deterministically falls back to `python-stdlib-ast` and
`ctxproof-lexer-v1` with zero mandatory dependencies (`dependencies = []`).

---

## Migrating from CTXPROOF v2.1.0 to v2.2.0

`ctxproof` v2.2.0 is a backward-compatible feature and hardening release. Existing
CLI commands, `.ctxproof.toml` schema `1`/`2` configurations, `.ctxproof-contract.toml`
schema `1`/`2` contracts, report JSON schema `2`, evidence manifests (`schema = 1`
and `2`), and exit codes (`0`/`1`/`2`) remain supported.

Review the following behavioral upgrades before upgrading CI pipelines or Python
API integrations:

### 1. `extract_symbols_for_path` upgrades to `"syntax-aware"` for non-Python languages

In `ctxproof/analyzers.py`, `extract_symbols_for_path(path, text)` now delegates
non-Python languages supported by `ctxproof/lang_parsers.py` — **JavaScript,
TypeScript, Go, Rust, Java, C, C++, C#, Ruby, PHP, Bash/Shell, PowerShell, Lua,
Luau, and SQL** — to `lang_parsers.analyze_syntax()`, returning:

- `capability_level = "syntax-aware"` (previously `"text-based"` or `"unsupported"`
  for languages such as Rust/C/C++/Luau/SQL).
- `supported = True` with line-numbered symbol coordinates derived from lexical
  tokenizers (`ctxproof-lexer-v1`) rather than regexes that matched inside comments.
- Python (`.py`, `.pyi`, `.pyw`) remains `"ast-aware"`. Languages without a lexical
  parser in `lang_parsers.py` (Kotlin, Swift, Scala) remain `"text-based"`,
  Markdown/reStructuredText remain `"documentation-links"`, and unknown extensions
  return `"unsupported"`.

**Action if using the Python API or parsing agent claim evidence:**
- Update any downstream test or integration asserting `capability_level == "text-based"`
  for TypeScript, JavaScript, Go, Rust, Java, C#, Ruby, or PHP to expect
  `"syntax-aware"`.
- Agent claims `symbol_defined`, `signature_changed`, and `api_compatible` on those
  15 languages now populate `evidence["kind"] = "syntax-aware"` instead of
  `"line-pattern"` or returning `unverified`.

### 2. Three new deterministic rules (`AST003`, `AST004`, `TST004` — 25 rules total)

`ctxproof` now ships **25 rules** (up from 22 in v2.1.0):

| Rule | Severity | Category | Scope |
|---|---|---|---|
| `AST003` | `warning` | `syntax` | Bare `except:` or broad `except Exception:`/`except BaseException:` with pass-only bodies in Python AST, plus empty `catch {}` blocks in JS/TS/Java/C#/C++/PHP |
| `AST004` | `warning` | `syntax` | Unreachable Python statements immediately following `return`, `raise`, `break`, or `continue` in the same block |
| `TST004` | `warning` | `tests` | Tautological constant/self-comparison assertions (`assert True`, `assert x == x`, `assertTrue(True)`, `assertEqual(a, a)`, `expect(true).toBe(true)`) and empty `pass`-only `test_*` functions |

**Impact on existing gates:**
- Under the `default` profile (`fail_on = "error"`), these three rules emit
  warnings and do not fail builds on their own, though they affect `score` and
  `risk_score`.
- Under `--profile strict` or `--fail-on warning`, newly introduced empty catches,
  unreachable statements, or vacuous assertions will now exit `1`.
- Prefer fixing the underlying handler, dead code, or assertion. Where legacy
  test stubs or intentional handlers must remain temporarily, add a reasoned
  `[[ctxproof.suppress]]` entry with an expiry date, or run `ctxproof baseline`
  if tracking pre-existing findings.
- Downstream scripts asserting exact rule counts (`22` -> `25`) or SARIF rule
  descriptor lengths should update to `25`.

### 3. Strict canonical JSON rejects `NaN` / `Infinity`

In `ctxproof/signing.py` (`canonical_json_bytes`) and `ctxproof/evidence.py`
(`_canonical_json`), canonical JSON serialization now enforces `allow_nan=False`:

- Payloads containing Python `math.nan`, `float("inf")`, or `float("-inf")` now
  fail closed (`SigningError` in `signing.py`, `ValueError` in `_canonical_json`)
  instead of emitting non-standard JSON tokens (`NaN`/`Infinity`) that produce
  inconsistent signatures across parsers.
- Existing valid evidence manifests (which contain only finite integers, strings,
  booleans, and `null`) are unaffected.

### 4. Additive 7-state verification model & stricter test/manifest validation

- `VerificationResult.to_dict()` now emits `verification_state` with one of the 7
  normalized states (`VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `INCONCLUSIVE`,
  `UNVERIFIABLE`, `POLICY_VIOLATION`, `NOT_APPLICABLE`), and each claim result adds
  `state`, `evidence_source`, `confidence_limitations`, and `remediation`.
- Existing `verdict` (`verified` / `failed` / `unverified`) and per-claim `status`
  (`verified` / `refuted` / `unverified`) remain unchanged for v2.0/v2.1 consumers.
- `test_evidence.py` now checks JUnit XML and TAP reports for duplicate case names
  with conflicting outcomes (`conflicting_cases`) and summary/attribute count
  mismatches (`count_mismatch`), marking contradictory runs `refuted`.
- `evidence.py` `_validate_v2_blocks` rejects schema `2` manifests with duplicate
  claim IDs or contradictory `verdict = "verified"` alongside non-verified required
  claims.

### 5. Policy inheritance (`extends`), conflict checks, and policy signatures

External `--policy PATH` files remain backward-compatible under `schema = 1` and
now support:

- **Inheritance (`extends`):** Child policies can inherit from a parent policy
  (outside the repository, up to depth `4`, cycle-checked). Attempting to weaken
  parent thresholds (`fail_on`, `min_confidence`, `max_files`, `max_lines`,
  `max_risk_score`, `min_tests`), turn off parent boolean gates, re-enable locked
  `allow_execution`, or widen `allowed_paths` / `allowed_commands` /
  `allowed_package_sources` raises `PolicyError` (exit `2`).
- **New optional policy controls:** `blocked_packages`, `allowed_package_sources`,
  `max_risk_score`, `required_claims`, `require_policy_signature`, and
  `block_config_weakening`.
- **Policy signatures:** Sign external policies with `ctxproof policy sign`
  (detached `<policy>.sig.json` under domain `ctxproof-policy-signature-v1\0`) and
  enforce via `require_policy_signature = true` or trust stores.

### 6. New optional extras, CLI commands, CI formats, and MCP tools

All additions are strictly opt-in and non-breaking:

- **Optional extras:**
  - `pip install 'ctxproof[parsers]'` adds optional `tree-sitter>=0.22` detection.
  - `pip install 'ctxproof[all]'` installs both `[signing]` and `[parsers]`.
  - `pip install ctxproof` remains zero-dependency.
- **New CLI commands & flags:**
  - `ctxproof evidence bundle` / `ctxproof evidence verify-bundle` (offline
    zip-slip/zip-bomb-protected `ctxproof-bundle-v1` archives).
  - `ctxproof policy sign` (detached Ed25519 signing for external policy files).
  - `ctxproof doctor --sandbox` (cross-platform sandbox & resource-limit report).
  - `ctxproof check --annotations github` (GitHub Actions workflow command annotations).
  - `--debug` and `--non-interactive` CLI options.
- **Expanded MCP server (`ctxproof mcp`):** Adds read-only tools
  `ctxproof_verify_contract`, `ctxproof_sandbox_status`, and `ctxproof_policy_status`
  (`9` read-only tools total, up from `6`).

---

## Migrating from CTXPROOF v2.0.0 to v2.1.0

`ctxproof` v2.1.0 preserves backward compatibility for v2.0.0 workflows, configs,
contracts, and existing v1 evidence manifests while closing security gaps identified
in the baseline audit.

### What stays compatible

- **CLI commands & flags:** `check` / `scan`, `rules`, `explain`, `init`, `doctor`,
  `baseline`, `graph`, `impact`, `agent verify` / `template`, `evidence create` /
  `verify`, and `mcp` keep all v2.0.0 subcommands, defaults, and exit semantics (`0`/`1`/`2`).
- **Configuration (`.ctxproof.toml`):** Schema `1` and `2` config files, profiles
  (`default`, `strict`, `security`, `lightweight`), `[[ctxproof.suppress]]`, baselines,
  and `CTXPROOF_*` environment variables work unchanged.
- **Task contracts (`.ctxproof-contract.toml`):** Schema `1` contracts with the 6
  original claim kinds (`file_changed`, `file_exists`, `symbol_defined`, `test_passes`,
  `docs_updated`, `no_findings`) remain fully supported; schema `2` adds `[scope]`,
  `[execution]` metadata, and 9 new deterministic claim kinds.
- **Legacy v1 evidence verification:** `ctxproof evidence verify` validates existing
  `schema = 1` manifests for local SHA-256 integrity and worktree state binding,
  marking `legacy_schema = true` in JSON output. Legacy manifests cannot carry
  cryptographic signatures and fail `--require-signature`.
- **Report JSON Schema 2:** Additive `analysis` fields (`coverage`, `git_state`,
  `sensitive_paths`, `path_collisions`, `rules_failed`, `cache`, `policy`) live
  under `analysis` so schema `2` consumers continue validating cleanly. Fixed the
  v2.0.0 rule ID regex (`^[A-Z]{2,4}[0-9]{3}$`) so `SP001..SP003` and `REPO001` validate
  under [schemas/report-v2.schema.json](../schemas/report-v2.schema.json).

### Security behavior changes to be aware of

1. **Evidence `schema = 2` is now the default output of `evidence create`:**
   - Adds `repository.identity`, `state.tree`, `submodules`, `policy`, `analyzers`,
     `coverage`, `test_evidence`, `challenge_nonce`, `execution_metadata`, and
     `reproducible_digest`.
   - Pass `schema=1` explicitly only if calling Python API `build_manifest(..., schema=1)`
     for legacy downstream consumers.
2. **External `--policy` files cannot live inside the inspected repository:**
   - Placing a `--policy` file inside the repository root is rejected with exit `2`.
3. **Bare Git repositories are rejected:**
   - `find_repo_root` refuses bare repositories because `ctxproof` verifies working-tree
     and index diffs.
4. **Python `SEC001`/`SEC002` checks use Python AST instead of line regexes:**
   - False positives inside Python docstrings, comments, and string literals are
     eliminated cleanly. Non-Python files and unparseable Python still fall back to
     line patterns.
5. **Stricter test evidence checks under v2 claims & policies:**
   - Setting `min_tests`, `require_structured = true`, or declaring `report_path`
     rejects empty suites, unchanged stale test reports, and exit-0 commands whose
     structured JUnit/TAP/unittest/pytest reports contain failing or error tests.
6. **`--require-sandbox` fails closed:**
   - Because direct execution (`restricted-direct`) is not an OS sandbox, requesting
     `--require-sandbox` on systems without `bwrap` or `firejail` refuses execution cleanly
     instead of silently running unsandboxed.
7. **New rule `DEP002` (22 rules total, up from 21):**
   - Flags newly added unpinned wildcard versions (`"*"` / `"latest"`), plain HTTP
     package/index URLs, and unpinned `git+https://` / `git+ssh://` dependencies inside
     changed manifests (`warning` severity). Suppress intentionally with
     `[[ctxproof.suppress]] rule = "DEP002"`.
