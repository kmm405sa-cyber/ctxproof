# CTXPROOF v2.3.1 — Test and Validation Results

Recorded: 2027-01-02 on `main` (`v2.3.1` preparation; `Windows 11`, `AMD64`, `CPython 3.11.1`, `git version 2.56.1.windows.1`).
All figures below come directly from executed runs; checks not run locally are marked `NOT TESTED locally`.

---

## 1. Automated Test Matrix

| Environment | Command | Total | Passed | Failed / Errors | Skipped | Notes |
|---|---|---:|---:|---:|---:|---|
| Windows 11 CPython `3.11.1` (`.venv`, `[signing]` + test tools, zero `tiktoken`) | `python -m coverage run --branch --source=ctxproof -m unittest discover -s tests -t . -v` | **560** | **556** | 0 | 4 | `260.760s`; 4 Windows symlink privilege skips (`test_doc_repair`, `test_evidence`, `test_paths`) |
| Windows 11 CPython `3.11.1` (`tiktoken 0.14.0` installed, offline BPE cache) | `python -m unittest tests.test_security tests.test_token_opt tests.test_mcp tests.test_v23_integration tests.test_benchmark_independent -v` | **58** | **58** | 0 | 0 | `37.348s`; verifies `SP001` tokenizer boundary fix, `o200k_base` / `cl100k_base` / `p50k_base`, & external benchmark suite |
| Standalone Linux / macOS runners & native `tree_sitter` grammar wheels | — | — | — | — | — | `NOT TESTED locally` (configured in `.github/workflows/ci.yml`, `release.yml`, `release-binaries.yml`) |

---

## 2. Branch Code Coverage (`coverage --branch`)

Measured across `ctxproof/` during the `560`-test `.venv` run (`coverage json` exact totals on `CPython 3.11.1`):

| Metric | Covered | Total | Percentage |
|---|---:|---:|---|
| Statements | `12,897` | `14,756` | **`87.40%`** |
| Branches (exact `coverage.json`) | `5,371` full (+ `1,093` partial) | `6,922` | **`77.59%`** |
| Combined (`percent_covered`) | — | — | **`84.27%`** (`84%` CLI display) |

### Observed Module Coverage Highlights

- **100% modules:** `model.py`, `profiles.py`, `rules/hygiene.py`, `rules/risk.py`, `rules/rot.py`, `textsafe.py`.
- **90%–95% security, scanning & evidence modules:** `scanner.py` (`95%`), `rules/security_extra.py` (`95%`), `render.py` (`94%`), `rules/documentation.py` (`93%`), `rules/python_ast.py` (`93%`), `rules/security.py` (`93%`), `policy.py` (`91%`), `test_evidence.py` (`91%`), `suppressions.py` (`90%`).
- **73%–88% extended modules:** `symbol_map.py` (`88%`), `rules/tests.py` (`88%`), `token_opt.py` (`84%`), `paths.py` (`83%`), `nl_claims.py` (`82%`), `signing.py` (`80%`), `treesitter_engine.py` (`73%` — native `tree_sitter` grammar wheels absent locally).

---

## 3. Property & Fuzz Testing (`scripts/fuzz_harness.py`)

Executed with `--iterations 150` (`hypothesis 6.179.0`, `derandomized_seed: true`, `11` targets × `150` examples = **`1,650` generated inputs**, **`0` failures**):

| Target | Examples | Duration (s) | Failures | Status |
|---|---:|---:|---:|---|
| `diffparse.parse_unified_diff` | 150 | 0.221 | 0 | PASS |
| `budgets.json_and_xml` | 150 | 0.046 | 0 | PASS |
| `paths.containment_and_collisions` | 150 | 0.187 | 0 | PASS |
| `contracts_and_policy.parsers` | 150 | 0.292 | 0 | PASS |
| `policy.parse_policy` | 150 | 0.204 | 0 | PASS |
| `lang_parsers.lex_source` | 150 | 0.123 | 0 | PASS |
| `lang_parsers.analyze_syntax` | 150 | 0.468 | 0 | PASS |
| `archives.validate_zip_archive` | 150 | 0.207 | 0 | PASS |
| `test_evidence.parsers` | 150 | 0.045 | 0 | PASS |
| `mcp.stdio_protocol` | 150 | 0.093 | 0 | PASS |
| `render_and_evidence.verify` | 150 | 0.470 | 0 | PASS |

---

## 4. AST Mutation Testing (`scripts/mutation_test.py`)

Executed with `--max-mutants 8` per module across all 6 critical security modules (**`31 / 48` mutants killed = `64.6%`** in `347.49s`):

| Module | Candidate Sites | Tested | Killed | Survived | Kill Rate | Surviving Lines |
|---|---:|---:|---:|---:|---:|---|
| `ctxproof/budgets.py` | 31 | 8 | 7 | 1 | **87.5%** | `L160` |
| `ctxproof/execsec.py` | 155 | 8 | 4 | 4 | **50.0%** | `L109`, `L314`, `L485`, `L643` |
| `ctxproof/signing.py` | 146 | 8 | 5 | 3 | **62.5%** | `L42`, `L249`, `L632` |
| `ctxproof/policy.py` | 215 | 8 | 5 | 3 | **62.5%** | `L69`, `L250`, `L759` |
| `ctxproof/astpy.py` | 148 | 8 | 4 | 4 | **50.0%** | `L25`, `L181`, `L441`, `L532` |
| `ctxproof/archives.py` | 62 | 8 | 6 | 2 | **75.0%** | `L241`, `L255` |
| **Total** | **757** | **48** | **31** | **17** | **64.6%** | Tracked for additional unit assertions |

---

## 5. Independent Benchmarks & Static Checks

| Check | Command | Result |
|---|---|---|
| Bytecode compile | `python -m compileall -q ctxproof tests scripts` | Exit `0` |
| Relative Markdown links | `python scripts/check_links.py` | Exit `0` (`54` Markdown files checked) |
| External OSS benchmarks | `python scripts/benchmark_independent.py --repos-dir ... --keep-repos --iterations 3 --json-out docs/engineering/benchmark-independent-v2.3.1.json` | Exit `0` (`5` external OSS repos + internal reference; `96.64%` mean byte reduction, `95.98%` mean `o200k_base` reduction) |
| Post-doc packaging, binary & self-check | `python -m build`, `twine check --strict`, `--no-deps` wheel smoke, `build_binary.py --smoke-test`, `ctxproof check` | Executed cleanly during release prep (`v2.3.1`) |
