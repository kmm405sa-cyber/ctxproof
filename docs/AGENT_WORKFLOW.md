# Agent Verification Workflow

`ctxproof agent verify` checks what an agent or author *claims* about a change
against repository state and the scan report. Statements are never trusted; each
claim is mapped to a deterministic check with status `verified`, `refuted` or
`unverified`.

## Contract format

Contracts are TOML, schema `1` or `2`, loaded from `.ctxproof-contract.toml` by
default or `--contract PATH`. Schema `2` contracts add top-level `[scope]`
(`allowed_paths`, `forbidden_paths`) and non-authorizing `[execution]` metadata.
CLI contract paths must resolve inside the repository; symlinks/junctions
escaping the repository are rejected. Maximum file size is 1 MiB.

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

## Claim kinds (15 deterministic checks)

| Kind | Required keys | Optional keys | Verification rule |
|---|---|---|---|
| `file_changed` | `path` (glob) | `required` | Verified if any touched diff path (including rename old paths) matches `fnmatch` |
| `file_exists` | `path` (literal) | `required` | Verified if literal path exists as a regular file inside the working tree |
| `file_removed` | `path` (glob) | `required` | Verified if deleted or renamed-away path in diff matches glob |
| `file_unchanged` | `path` (glob) | `required` | Verified if no touched diff path matches glob |
| `scope_respected` | `[scope]` or `allowed_paths`/`forbidden_paths` | `required` | Verified if all touched diff paths stay inside allowed globs and outside forbidden globs |
| `content_changed` | `path` (literal), `pattern` | `required` | Verified if added diff lines in `path` match regex/literal `pattern` |
| `symbol_defined` | `path`, `symbol` | `required` | Python `.py`/`.pyi` AST top-level check; line-pattern extractor on supported non-Python; else `unverified` |
| `symbol_removed` | `path`, `symbol` | `required` | AST/extractor check comparing `HEAD:path` vs working tree |
| `signature_changed` | `path`, `symbol` | `required` | Python AST normalized signature diff against `HEAD:path` (`unverified` outside Python) |
| `api_compatible` | `path` | `required` | Python AST public API compatibility check against `HEAD:path` (`unverified` outside Python) |
| `dependency_changed` | `path`, `package` | `required` | Verified if manifest diff lines mention `package` |
| `config_changed` | `path`, `key` | `required` | Structural TOML/JSON dotted-key diff against `HEAD:path` (`unverified` for other extensions) |
| `test_passes` | `command` | `timeout`, `min_tests`, `test_name`, `report_path`, `report_format`, `require_structured`, `allow_empty`, `required` | Disabled without `--run-checks` (or policy approval); runs under `execsec.py` + `test_evidence.py` (JUnit XML, TAP, unittest, pytest; empty/stale/contradictory detection; `--require-sandbox` fails closed) |
| `docs_updated` | none | `path`, `required` | Verified if changed docs path matches glob |
| `no_findings` | none | `severity`, `required` | Verified if no active findings meet severity threshold |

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
  "version": "2.3.1",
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
# 1. Verify structured contract claims or natural-language prose without executing commands
ctxproof agent verify --contract .ctxproof-contract.toml --format json
ctxproof agent verify --text "Updated src/orders.py and added tests" --format json
ctxproof agent extract-contract --text "Updated src/orders.py and added tests" -o .ctxproof-contract.toml

# 2. Only for a trusted contract, allow declared checks to execute
ctxproof agent verify --contract .ctxproof-contract.toml --run-checks

# 3. Produce state-bound evidence (rejects repository mutations during checks)
ctxproof evidence create --run-checks --contract .ctxproof-contract.toml

# 4. Enforce integrity, current state and verdict
ctxproof evidence verify
```

For untrusted contracts (for example from an external contributor), run step 1
only. Steps 2-3 execute with allowlisted environment variables, secret scrubbing,
timeouts, and bounded redacted capture, and require OS isolation only when
`--require-sandbox` is passed on Linux (`bwrap`/`firejail`). See
[THREAT_MODEL.md](THREAT_MODEL.md).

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
