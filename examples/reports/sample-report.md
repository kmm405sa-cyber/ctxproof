# ctxproof report

**Result:** `PASS` · **Score:** `94/100 (A)` · **Risk:** `moderate` (23/100) · **Fail threshold:** `error`

| Metric | Value |
|---|---|
| Repository | `ctxproof-sample-f3u6gi9u` |
| Diff | working tree vs HEAD |
| Profile | `default` |
| Files changed | 3 |
| Lines changed | +26 / -1 |
| Findings | 0 errors · 1 warning · 1 info |
| Suppressed | 0 |
| Risk | moderate risk driven by correctness (1 warning), documentation (1 info) |

## Findings

### 1. Silent broad or bare exception handler (`AST003`)

- **Severity:** `warning` · **Confidence:** `high`
- **Category:** Python AST
- **Location:** `src/orders.py:4`
- **Detail:** broad 'except Exception:' silently discards errors without handling
- **Fix:** Catch specific exceptions and handle, log, or re-raise instead of silently swallowing errors.
- **Fingerprint:** `50003902f37c6d8c`

### 2. Code changed without documentation update (`DOC003`)

- **Severity:** `info` · **Confidence:** `low`
- **Category:** Documentation & context
- **Location:** repository
- **Detail:** 1 source file(s) changed without a documentation update (src/orders.py)
- **Fix:** Update the README or docs when behavior or interfaces change.
- **Fingerprint:** `258e772d1ca0b2ff`

## Analyzer capabilities

- **Optional tree-sitter:** not installed
- **Registered parsers:** 16
- **Changed files by level:** ast-aware: 2, unsupported: 1

| File | Language | Capability | Backend |
|---|---|---|---|
| `.ctxproof-contract.toml` | unknown | `unsupported` | `none` |
| `src/orders.py` | Python | `ast-aware` | `python-stdlib-ast` |
| `tests/test_orders.py` | Python | `ast-aware` | `python-stdlib-ast` |

## Verification limitations

- 1 changed file(s) have unregistered extensions and received generic diff checks only (no language parser).
- Non-Python analysis scope uses syntax-aware lexical tokenizers or line patterns without external compilation or typechecking.
- Passive static checks only: scan does not execute repository code, run test suites, invoke external typecheckers, or query remote vulnerability databases.
