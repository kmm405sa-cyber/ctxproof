# Migrating from CTXPROOF v2.0.0 to v2.1.0

`ctxproof` v2.1.0 preserves backward compatibility for v2.0.0 workflows, configs,
contracts, and existing v1 evidence manifests while closing security gaps identified
in the baseline audit.

## What stays compatible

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

---

## Security behavior changes to be aware of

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
