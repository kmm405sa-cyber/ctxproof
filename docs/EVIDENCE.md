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

Schema version `2` (default since `v2.1.0`), kind `ctxproof-evidence`. JSON Schemas:
[schemas/evidence-v2.schema.json](../schemas/evidence-v2.schema.json) and legacy
[schemas/evidence-v1.schema.json](../schemas/evidence-v1.schema.json).

```json
{
  "schema": 2,
  "kind": "ctxproof-evidence",
  "tool": { "name": "ctxproof", "version": "2.3.1", "engine_version": "2.3.1" },
  "repository": { "name": "acme-orders", "identity": "<64 hex>" },
  "state": {
    "head": "5eb3e2f0b0c9...",
    "tree": "9ab12c...",
    "worktree_digest": "<64 hex>",
    "submodules": { "count": 0, "content_included": false, "truncated": false, "entries": [] },
    "diff_mode": "worktree",
    "diff_label": "working tree vs HEAD",
    "diff_sha256": "<64 hex>",
    "files_considered": 42,
    "unborn": false,
    "detached_head": false,
    "shallow_clone": false,
    "linked_worktree": false
  },
  "contract": { "id": "orders-validation", "title": "...", "sha256": "<64 hex>", "path": ".ctxproof-contract.toml", "schema": 2 },
  "policy": { "policy_digest": "<64 hex>", "rules_digest": "<64 hex>", "profile": "default", "fail_on": "error", "external_policy_applied": false },
  "analyzers": { "python_ast": "cpython-3.12", "line_pattern": "2.3.1", "git_version": "git version ..." },
  "coverage": { "coverage_complete": true, "files_processed": 42, "bytes_processed": 18240, "limit_events": [] },
  "verdict": "verified",
  "verification": { "...": "..." },
  "test_evidence": [],
  "scan": { "result": "pass", "score": 100, "grade": "A", "fail_on": "error", "profile": "default", "risk_score": 0, "risk_level": "low", "errors": 0, "warnings": 0, "infos": 0, "suppressed": 0 },
  "challenge_nonce": null,
  "execution_metadata": { "timestamp_utc": null, "timestamp_trusted": false, "platform": "Linux", "python_version": "3.12.16", "sandbox_backends": ["restricted-direct"] },
  "reproducible_digest": "sha256:<64 hex>",
  "digest": "sha256:<64 hex>"
}
```

### Canonical digests & signatures

- **`reproducible_digest`:** `sha256:` over canonical sorted-key UTF-8 JSON excluding
  `digest`, `reproducible_digest`, `signatures`, and `execution_metadata`.
- **`digest`:** `sha256:` over canonical JSON excluding `digest` and `signatures`.
- **Optional Ed25519 signatures:** embedded `signatures` array or detached
  `<manifest>.sig.json` computed over `"ctxproof-evidence-signature-v1\0"` + canonical JSON.
  See [SIGNING.md](SIGNING.md) for key generation, trust stores, rotation, and revocation.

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

1. **Kind and schema** (`kind == "ctxproof-evidence"`, `schema` in `{1, 2}`). Legacy
   schema `1` manifests validate for local integrity/state (`legacy_schema: true`)
   and cannot carry signatures.
2. **Digest & signature verification** (constant-time `digest` and `reproducible_digest`,
   plus optional/required Ed25519 signature verification failing closed if
   `cryptography` is absent or signer is revoked/untrusted).
3. **Verdict and block structure** (`verdict`, `state`, `contract`, and v2 required
   blocks).
4. **Current state & replay checks:** recomputes `repository_identity`, HEAD,
   worktree digest, submodule states, contract digest, active policy digest, and
   `--expect-nonce`.
5. Replay/policy/state mismatches mark `status = "stale"` (`freshness = "stale"` or
   `"replay_mismatch"`); otherwise `valid` (`freshness = "current"`).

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
