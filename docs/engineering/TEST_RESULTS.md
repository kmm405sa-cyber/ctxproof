# CTXPROOF v2.3.0 — Test and Validation Results

Recorded: 2027-01-02 on branch `release/v2.3.0` (`Windows 11`, `AMD64`, `CPython 3.11.1`, `git version 2.56.1.windows.1`).
All figures below come directly from tool runs executed against the `release/v2.3.0` working tree; checks not run locally are marked `NOT TESTED locally`.

---

## 1. Automated Test Matrix

| Environment | Command | Total | Passed | Failed / Errors | Skipped | Notes |
|---|---|---:|---:|---:|---:|---|
| Windows 11 CPython `3.11.1` (`.venv`, `[signing]` + test tools) | `python -m coverage run --branch --source=ctxproof -m unittest discover -s tests -t . -v` | **554** | **550** | 0 | 4 | 4 Windows symlink privilege skips (`test_doc_repair`, `test_evidence`, `test_paths`) |
| Standalone zero-dep (`-I`) & Linux / macOS CI matrix | — | — | — | — | — | `NOT TESTED locally` on Linux/macOS in this pass (covered via `.github/workflows/ci.yml`); clean `--no-deps` wheel install verified locally on Windows |

---

## 2. Branch Code Coverage (`coverage --branch`)

Measured across `ctxproof/` during the `554`-test run (`CPython 3.11.1`, `.venv`):

| Metric | Covered | Total | Percentage |
|---|---:|---:|---:|
| Statements | 12,759 | 14,606 | **87.35%** |
| Branches | 5,775 | 6,862 | **84.16%** |
| Combined (`coverage report` total) | 18,534 | 21,468 | **86.33%** (`84%` integer display) |

### Module Highlights & Coverage Gaps

- **100% covered modules:** `ctxproof/__init__.py`, `assessment.py`, `languages.py`, `model.py`, `profiles.py`, `rules/hygiene.py`, `rules/risk.py`, `rules/rot.py`, `textsafe.py`.
- **High-coverage security & verification modules:** `budgets.py` (`99%`), `analyzers.py` (`98%`), `config.py` (`98%`), `context.py` (`96%`), `scanner.py` (`95%`), `catalog.py` (`95%`), `rules/security_extra.py` (`95%`), `render.py` (`94%`), `mcp.py` (`93%`), `rules/security.py` (`93%`), `rules/documentation.py` (`93%`), `rules/python_ast.py` (`93%`), `mdlinks.py` (`93%`), `test_evidence.py` (`91%`), `policy.py` (`91%`), `depgraph.py` (`90%`), `suppressions.py` (`90%`).
- **v2.3.0 modules & remaining gaps:** `symbol_map.py` (`88%`), `context_rot.py` (`85%`), `diff_format.py` (`85%`), `doc_repair.py` (`85%`), `token_opt.py` (`83%`), `nl_claims.py` (`82%`), `instructions.py` (`81%`), `treesitter_engine.py` (`73%` — native `tree_sitter` runtime grammar wheel branches require optional `ctxproof[parsers]` packages), and `hooks.py` (`69%`).
- Combined coverage sits slightly below `90%` / `85%` targets primarily due to POSIX/macOS execution branches untested on Windows (`execsec.py` `85%`, `paths.py` `83%`), CLI interactive/error formatting paths (`cli.py` `74%`), optional `tree_sitter` grammar paths when absent (`treesitter_engine.py` `73%`), and `signing.py` crypto-absent branches (`80%`).

---

## 3. Property & Fuzz Testing (`scripts/fuzz_harness.py`)

Executed with `--iterations 150` (`hypothesis 6.179.0`, `derandomized_seed: true`, `11` targets × `150` examples = **`1,650` generated inputs**, **`0` failures**):

| Target | Examples | Duration (s) | Failures | Status |
|---|---:|---:|---:|---|
| `diffparse.parse_unified_diff` | 150 | 0.309 | 0 | PASS |
| `budgets.json_and_xml` | 150 | 0.046 | 0 | PASS |
| `paths.containment_and_collisions` | 150 | 0.191 | 0 | PASS |
| `contracts_and_policy.parsers` | 150 | 0.289 | 0 | PASS |
| `policy.parse_policy` | 150 | 0.204 | 0 | PASS |
| `lang_parsers.lex_source` | 150 | 0.125 | 0 | PASS |
| `lang_parsers.analyze_syntax` | 150 | 0.469 | 0 | PASS |
| `archives.validate_zip_archive` | 150 | 0.209 | 0 | PASS |
| `test_evidence.parsers` | 150 | 0.045 | 0 | PASS |
| `mcp.stdio_protocol` | 150 | 0.093 | 0 | PASS |
| `render_and_evidence.verify` | 150 | 0.480 | 0 | PASS |

---

## 4. AST Mutation Testing (`scripts/mutation_test.py`)

Executed with `--max-mutants 8` per module across all 6 critical security modules (**`40 / 48` mutants killed = `83.3%`**):

| Module | Candidate Sites | Tested | Killed | Survived | Kill Rate | Surviving Lines |
|---|---:|---:|---:|---:|---:|---|
| `ctxproof/budgets.py` | 31 | 8 | 7 | 1 | **87.5%** | `L160` (`True->False`) |
| `ctxproof/execsec.py` | 155 | 8 | 4 | 4 | **50.0%** | `L109`, `L314`, `L485`, `L643` |
| `ctxproof/signing.py` | 146 | 8 | 6 | 2 | **75.0%** | `L42` (`True->False`), `L249` (`Not->identity`) |
| `ctxproof/policy.py` | 215 | 8 | 8 | 0 | **100.0%** | — |
| `ctxproof/astpy.py` | 148 | 8 | 7 | 1 | **87.5%** | `L441` (`NotIn->In`) |
| `ctxproof/archives.py` | 62 | 8 | 8 | 0 | **100.0%** | — |
| **Total** | **757** | **48** | **40** | **8** | **83.3%** | Observed gaps tracked for hardening |

---

## 5. Static, Link, Packaging, Binary & Self-Verification Checks

| Check | Command | Result |
|---|---|---|
| Bytecode compile | `python -m compileall -q ctxproof tests scripts` | Exit `0` |
| Relative Markdown links | `python scripts/check_links.py` | Exit `0` |
| Schema v2 category check | `schemas/report-v2.schema.json` (`rot` added) & `schemas/evidence-v2.schema.json` | Validated |
| Distribution metadata & strict check | `python -m build --outdir dist` & `twine check --strict dist/*` | `PASSED` (`wheel` + `sdist` + CycloneDX SBOM + `SHA256SUMS`) |
| Clean wheel install (no deps) | `pip install --no-deps dist/ctxproof-2.3.0-py3-none-any.whl` | `ctxproof 2.3.0`, `rules --json` (`29` rules), `doctor --json` exit `0` |
| Standalone Windows native binary | `scripts/build_binary.py --distpath dist-binary --smoke-test` | Built `ctxproof.exe` cleanly & passed CLI/map/context/instructions smoke tests outside venv |
| Self-scan against `main` | `python -m ctxproof check --base main --fail-on error --color never` | Exit `0` (`0` errors) |
