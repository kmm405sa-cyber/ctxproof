# CI/CD Templates for CTXPROOF v2.3.0

Copyable, least-privilege CI/CD pipeline templates and local hook configurations
for `ctxproof` v2.3.0. Each template runs deterministically offline once `ctxproof`
is installed and requires zero third-party runtime dependencies for core verification.

## Template index

| Template | Platform / Tool | Key features |
|---|---|---|
| [ctxproof-reusable.yml](../../.github/workflows/ctxproof-reusable.yml) | GitHub Actions (`workflow_call`) | Reusable least-privilege workflow with `fail-on`, `profile`, `annotations`, `upload-sarif`, `policy-file`, and optional `evidence verify` |
| [github-actions-verify.yml](github-actions-verify.yml) | GitHub Actions | Standalone PR/push verification with pinned action SHAs, `--annotations github`, SARIF 2.1.0 upload, step summary, and optional `policy check` / `evidence verify` |
| [gitlab-ci.yml](gitlab-ci.yml) | GitLab CI/CD | Merge request and default branch verification with `GIT_DEPTH: "0"`, JUnit test reports, JSON/Markdown artifacts, and clean worktree handling |
| [Jenkinsfile](Jenkinsfile) | Jenkins (Declarative) | Multibranch PR/branch verification in isolated temp virtualenv, shell-injection-safe `env` binding, JUnit publishing, and external policy/evidence support |
| [azure-pipelines.yml](azure-pipelines.yml) | Azure Pipelines | PR/push verification with `fetchDepth: 0`, JUnit test results publishing, SARIF/JSON/Markdown pipeline artifacts, and exit code `0`/`1`/`2` handling |
| [bitbucket-pipelines.yml](bitbucket-pipelines.yml) | Bitbucket Pipelines | Full-depth PR and main verification writing JUnit XML to `test-reports/` and optional `policy check` / `evidence verify` |
| [.pre-commit-config.yaml](.pre-commit-config.yaml) | `pre-commit` | Staged-change verification hook pinned to `v2.3.0`, local system hook alternative, and optional manual `evidence verify` hook |

## Shared conventions across templates

- **Exit codes (`0` / `1` / `2`):**
  - `0`: Verification passed (no findings at or above `--fail-on`, compliant policy, verified evidence).
  - `1`: Gate failed (findings met `--fail-on`, config weakened external policy, or valid evidence carries a `failed`/`unverified` verdict).
  - `2`: Usage, Git, configuration, baseline, policy-load, or stale/invalid/untrusted evidence error.
- **Full history clones:** `--base` merge-base diffs require complete branch history (`fetch-depth: 0` in GitHub/Azure, `GIT_DEPTH: "0"` in GitLab, `clone: depth: full` in Bitbucket).
- **Clean working tree for evidence:** Report outputs (`.sarif`, `.json`, `.xml`, `.md`) are written to runner temporary directories outside the checkout until after `ctxproof evidence verify` finishes, so untracked report files never invalidate `worktree_digest`.
- **Trusted external policy boundary:** `--policy` and `ctxproof policy check --policy` reject policy files stored inside the inspected repository (exit `2`). Place organization policy files in runner-mounted paths or a separate trusted configuration checkout outside the repository root.
- **Untrusted PR safety:** Templates never enable `--run-checks` on untrusted pull request contracts and never expose repository secrets to PR verification steps.

## Related documentation

- [Agent Verification Workflow](../../docs/AGENT_WORKFLOW.md)
- [Evidence Manifests](../../docs/EVIDENCE.md)
- [Cryptographic Evidence Signing](../../docs/SIGNING.md)
- [Trusted Operator Policies](../../docs/POLICY.md)
- [Main README](../../README.md)
