# Agent Verification Workflow

`ctxproof agent verify` checks what an agent or author *claims* about a change
against repository state and the scan report. Statements are never trusted; each
claim is mapped to a deterministic check with status `verified`, `refuted` or
`unverified`.

## Contract format

Contracts are TOML, schema `1`, loaded from `.ctxproof-contract.toml` by default or
`--contract PATH`. CLI contract paths must resolve inside the repository; symlinks
escaping the repository are rejected. Maximum file size is 1 MiB. Unknown keys are
rejected at every level.

```toml
schema = 1

[task]
id = "orders-validation"          # [A-Za-z0-9_.-]{1,64}
title = "Add order validation"    # optional, <= 200 chars
description = "..."               # optional, <= 1000 chars

[[claims]]
id = "C1"                         # unique per contract, same ID pattern
statement = "validate_order is defined"  # non-empty, <= 500 chars
kind = "symbol_defined"
path = "src/orders.py"
symbol = "validate_order"
required = true                   # optional, default true

[[claims]]
id = "C2"
statement = "The test suite passes"
kind = "test_passes"
command = ["python", "-m", "unittest", "discover", "-s", "tests"]
timeout = 120                     # optional, 1-300 seconds, default 120
```

At least one claim is required and at least one claim must have `required = true`;
otherwise the verdict has no meaning. Claim statements are normalized whitespace
for display and never evaluated as logic.

Generate a commented starting file with:

```bash
ctxproof agent template -o .ctxproof-contract.toml
```

## Claim kinds

| Kind | Required keys | Optional keys | Verification rule |
|---|---|---|---|
| `file_changed` | `path` (glob allowed) | `required` | Verified if any path touched by the current change set (including old paths of renames) matches the shell-style glob |
| `file_exists` | `path` (literal) | `required` | Verified if the literal path exists as a file inside the repository working tree |
| `symbol_defined` | `path`, `symbol` | `required` | Python `.py`/`.pyi`: verified if `symbol` is a top-level function, class, assignment or annotated assignment in the successfully parsed file. Other supported languages: line-pattern symbol extractor. Unsupported extension: `unverified`. Parse failure: `refuted`. |
| `test_passes` | `command` (non-empty string array, max 64 items, 4096 chars each) | `timeout`, `required` | Without `--run-checks`: `unverified`. With it: process exit `0` → `verified`; non-zero or timeout → `refuted`; launch failure → `unverified`. Relative executable paths with separators must stay inside the repository. |
| `docs_updated` | `path` (glob allowed, optional in parser; if omitted matches any doc) | `required` | Verified if at least one changed path is a documentation file (`.md`, `.markdown`, `.mdx`, `.rst`) and matches the glob |
| `no_findings` | none | `severity` (`error` by default, or `warning`/`info`), `required` | Verified if no **active** finding (after suppressions/baseline) in the scan report is at or above `severity`; otherwise refuted |

Notes:

- Paths must be repository-relative; absolute paths, drive-qualified paths, `..`
  segments and glob characters in literal-path fields are rejected. Patterns are
  matched with `fnmatch`.
- `symbol_defined` Python checks use top-level module definitions only. Nested
  functions/classes and local variables do not satisfy the claim. For `.py` files
  that fail to parse, the claim is refuted with a parse reason.
- Non-Python line-pattern symbol extraction is available for JavaScript/TypeScript,
  Go, C#, Java, Kotlin, Ruby, PHP, Rust, Swift and Scala. It recognizes common
  declaration forms and is not a parser. Files such as `.txt` return `unverified`.
- `test_passes` claims run the command with `cwd` set to the repository root,
  `stdin` from the null device, stdout/stderr to the null device, `shell=False`.
  Only the exit status is recorded; command output is not captured, rendered,
  stored in evidence or available as a diagnostic.
- `no_findings` checks the scan report produced from the same source selection
  flags (`--staged`, `--base`, `--range`, profile, config). It does not check
  findings that were suppressed or baselined.

## Verdict semantics

Required claims decide the verdict; optional claims are evaluated and displayed but
do not change it.

1. If any required claim is `refuted` → verdict `failed`.
2. Otherwise, if any required claim is `unverified` → verdict `unverified`.
3. Otherwise → verdict `verified`.

Refuted takes precedence over unverified. A verdict of `verified` means every
required claim was verified under the current repository state and inputs. It does
not prove the task was implemented well, secure or completely.

## Exit codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `agent verify` | Verdict `verified` | Verdict `failed` or `unverified` | Usage, git, config, contract error |
| `agent template` | Template written/printed | - | Output write failure |
| `evidence create` | Manifest written (any verdict) | - | Error; no manifest written |
| `evidence verify` | Valid + current + verdict `verified` | Valid + current + verdict `failed`/`unverified` | Invalid, stale, missing, contract mismatch, usage error |

## Output contract

`--format text` prints a header, contract ID/title, contract digest prefix, verdict,
one block per claim with status badge (`PASS`, `FAIL`, `UNKN`), kind, required flag,
statement and reason, and counts. `--format markdown` renders a claim table and
statements with all untrusted text escaped. `--format json` emits:

```json
{
  "tool": "ctxproof",
  "version": "2.0.0",
  "schema": 1,
  "result": {
    "contract": { "id": "orders-validation", "title": "...", "sha256": "..." },
    "verdict": "verified",
    "summary": { "verified": 1, "refuted": 0, "unverified": 0, "total": 1, "required": 1 },
    "claims": [
      {
        "id": "C1",
        "kind": "file_exists",
        "statement": "The README exists",
        "required": true,
        "status": "verified",
        "reason": "file 'README.md' exists in the working tree",
        "evidence": { "kind": "repository", "path": "README.md", "exists": true }
      }
    ]
  }
}
```

`evidence create` embeds this result in the manifest. See
[EVIDENCE.md](EVIDENCE.md) for the manifest schema.

## Recommended workflow

```bash
# 1. Verify claims without executing anything
ctxproof agent verify --contract .ctxproof-contract.toml --format json

# 2. Only for a trusted contract, allow declared checks to execute
ctxproof agent verify --contract .ctxproof-contract.toml --run-checks

# 3. Produce state-bound evidence (rejects repository mutations during checks)
ctxproof evidence create --run-checks --contract .ctxproof-contract.toml

# 4. Enforce integrity, current state and verdict
ctxproof evidence verify
```

For untrusted contracts (for example from an external contributor), run step 1
only. Steps 2-3 execute arbitrary commands with your privileges and are not
sandboxed. See [THREAT_MODEL.md](THREAT_MODEL.md#run-checks-safety-statement).

## Limitations

- Claims can only express what the built-in check kinds support. There is no
  general expression language, script hook or custom plugin.
- `file_exists` and `file_changed` prove presence/change, not correctness.
- `symbol_defined` is AST-based only for Python; line-pattern extractors for other
  languages can miss unusual formatting or be satisfied by comments/strings that
  look like declarations.
- `test_passes` proves a process exited `0`; it does not verify test coverage,
  relevance, determinism or freedom from side effects.
- Contract digests in output are SHA-256 prefixes/suffix values computed from raw
  contract bytes. They identify the evaluated contract text, not its author.
- If files change during `agent verify --run-checks`, the report reflects the scan
  taken before checks ran. Use `evidence create --run-checks` for a mutation-guarded
  handoff.
