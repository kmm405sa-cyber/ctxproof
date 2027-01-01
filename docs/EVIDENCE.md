# Evidence Manifests

`ctxproof evidence create` records a deterministic, state-bound verification
artifact. `ctxproof evidence verify` checks whether that artifact is intact, still
matches the repository and carries a verified verdict. The manifest is designed
for handoff between agents, reviewers and pipelines: **trust the evidence, not the
agent**.

## Commands and exit codes

```bash
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks
ctxproof evidence verify
```

`evidence create` runs the scan and contract verification, then writes
`.ctxproof/evidence.json` (or `-o PATH`). It exits `0` when the manifest was
written, regardless of verdict. A refuted or unverified verdict is still evidence;
use `evidence verify` as the gate. Errors exit `2` and do not write a manifest.

`evidence verify` classifies a manifest as:

| Status | Integrity | State | Verdict | Exit code |
|---|---|---|---|---|
| `valid` | ok | matches | `verified` | `0` |
| `valid` | ok | matches | `failed` or `unverified` | `1` |
| `stale` | ok | does not match | any | `2` |
| `invalid` | failed or malformed | not trusted | not trusted | `2` |
| missing / unreadable | - | - | - | `2` |

For stale and invalid manifests, `verify` prints reasons on stdout (or in JSON with
`--format json`). Errors loading files, invalid paths and contract errors print to
stderr and exit `2`.

## Manifest structure

Schema version `1`, kind `ctxproof-evidence`. The full JSON Schema is
[schemas/evidence-v1.schema.json](../schemas/evidence-v1.schema.json).

```json
{
  "schema": 1,
  "kind": "ctxproof-evidence",
  "tool": { "name": "ctxproof", "version": "2.0.0" },
  "repository": "acme-orders",
  "state": {
    "head": "5eb3e2f0b0c9...",
    "worktree_digest": "<64 hex>",
    "diff_mode": "worktree",
    "diff_label": "working tree vs HEAD",
    "diff_sha256": "<64 hex>",
    "files_considered": 42
  },
  "contract": {
    "id": "orders-validation",
    "title": "Add order validation",
    "sha256": "<64 hex of raw contract bytes>",
    "path": ".ctxproof-contract.toml"
  },
  "verdict": "verified",
  "verification": {
    "contract": { "id": "orders-validation", "title": "Add order validation", "sha256": "..." },
    "verdict": "verified",
    "summary": { "verified": 4, "refuted": 0, "unverified": 0, "total": 4, "required": 4 },
    "claims": [ "..." ]
  },
  "scan": {
    "result": "pass",
    "score": 100,
    "grade": "A",
    "fail_on": "error",
    "profile": "default",
    "errors": 0,
    "warnings": 0,
    "infos": 0,
    "suppressed": 0
  },
  "digest": "sha256:<64 hex>"
}
```

### Canonical digest

`digest` is `sha256:` followed by the hex SHA-256 of the UTF-8 canonical JSON of
the manifest **excluding the top-level `digest` field**, using sorted keys,
compact separators (`,` and `:`), no ASCII escaping. Verification recomputes the
digest and compares with `hmac.compare_digest`. Any structural or content change
without a matching recomputed digest makes the manifest `invalid`.

This is an integrity checksum, not a cryptographic signature. Anyone who can edit
the manifest can recompute the digest. See [Limitations](#limitations).

### State binding

`state` binds the verification to repository content at creation time:

- `head`: full HEAD commit hash, or `null` for an unborn repository.
- `worktree_digest`: SHA-256 over the sorted, deduplicated entries reported by
  `git ls-files -z --cached --others --exclude-standard`, excluding the manifest's
  own repository-relative path. Each entry contributes a normalized path and a type
  marker with content according to what exists on disk:
  - regular file: `file`, streamed content SHA-256, size;
  - symlink: `link` and the link target, never followed;
  - path whose real target escapes the repository: `escape`;
  - deleted tracked path: `missing`;
  - directory (for example a submodule): `dir`, path only;
  - invalid path shape: `invalid`;
  - unreadable error: `unreadable`.
- `diff_mode`, `diff_label` and `diff_sha256`: digest of the parsed change set from
  the scan (mode, each file path/status/old path/binary flag/similarity, added and
  removed lines with numbers and text).
- `files_considered`: number of entries included in the worktree digest.

The manifest path is excluded from both the scan change set (via extra exclude) and
the worktree digest, so writing the manifest does not invalidate its own state.
Ignored files are not listed by Git and therefore not hashed. `.git` internals are
not hashed; `head` covers the commit identity.

### Verification checks

`evidence verify` performs, in order:

1. **Kind and schema** (`kind == "ctxproof-evidence"`, `schema == 1`).
2. **Digest format and integrity** (constant-time comparison). On failure status is
   `invalid`, and the manifest's stored verdict is not returned or rendered.
3. **Verdict validity** (`verified`, `failed` or `unverified`), then state and
   contract block shape. Malformed blocks make the manifest `invalid`.
4. **Current state:** recomputes HEAD and worktree digest from the repository
   (again excluding the manifest path when verifying from CLI/MCP), and checks:
   - HEAD equals recorded `head`;
   - worktree digest equals recorded digest;
   - contract digest: using `--contract PATH` if supplied, otherwise the recorded
     repository-relative contract path. Missing, changed or invalid recorded
     contract paths produce stale reasons. If the manifest has no contract path
     (library-created external contract), contract drift is only covered by the
     worktree digest if the contract is inside the repository.
5. Any state/contract mismatch → `stale`; otherwise `valid`.

`evidence verify` does not re-run rules, claims or commands. It checks consistency
of the manifest with current repository state. To refresh findings or verdicts,
run `evidence create` again.

### Creation-time guards

- Contract paths from the CLI must resolve inside the repository.
- Output manifest paths must be repository-relative; traversal, absolute paths and
  symlink escapes are rejected. Writes use an unpredictable temporary file in the
  destination directory and atomic replacement.
- With `--run-checks`, repository state (`HEAD`, worktree digest and diff digest,
  excluding the manifest path) is captured before claim commands execute and compared
  afterward. If commands changed that state, creation fails with exit `2` and no
  manifest is written. Clean up generated files and re-run. Changes to git-ignored
  files and paths outside the repository are not detected by this guard.
- Manifest output is deterministic: creating twice over the same state produces
  identical bytes. The manifest itself is excluded from state.

## Limits and non-goals

- **Not a signature or attestation.** No private keys, identity, timestamp or
  transparency log are involved. Integrity detects corruption or uncoordinated
  edits, not a motivated attacker who recomputes the digest. in-toto/SLSA signing
  is deferred.
- **Working-tree binding, not commit-only binding.** Untracked non-ignored files and
  dirty worktree content change the digest. This is intentional for agent handoff,
  where work is often uncommitted, but means committing or editing files can make a
  manifest stale.
- **Git-visible files only.** Files excluded by `.gitignore` are not part of
  `worktree_digest`, and `.git` internals (refs, config, hooks) are outside state.
- **Large repositories cost more.** The worktree digest hashes every listed regular
  file without a per-file size cap (streaming in 1 MiB chunks) and Git entry listing
  is subject to the 64 MiB output cap. Hashing time grows with repository size.
- **HEADS and worktree races.** State is sampled before and during verification;
  concurrent local modifications can cause stale results, which fail closed.
- **Scan report is a summary.** The manifest records scan counts/score/result, not
  the full findings list; claim evidence contains fingerprints/rule IDs where
  applicable. Use the JSON report or CI artifact for full findings.
- **`test_passes` outputs are not stored or shown.** Only status, exit code, timeout
  flag and command metadata are recorded. See [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).
- **Suppressions affect claims.** `no_findings` evaluates active findings after
  suppressions/baselines configured for the run. The manifest records the
  suppressed count, not suppression reasons.
