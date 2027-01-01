# Support

Thanks for using `ctxproof`. This page explains where to get help and what to
include so problems can be resolved quickly.

## Documentation first

| Question | Read |
|---|---|
| Installation, commands, rules, configuration, outputs | [README.md](README.md) |
| Full reference, validation, benchmarks and limitations | [docs/REPORT.md](docs/REPORT.md) |
| How the pieces fit together | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Agent contracts and verdicts | [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md) and [docs/EVIDENCE.md](docs/EVIDENCE.md) |
| MCP client setup and tools | [docs/MCP.md](docs/MCP.md) |
| Trust boundaries and residual risks | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| CI, pre-commit and agent templates | [examples/](examples/) |
| Troubleshooting environment issues | Run `ctxproof doctor --json` and inspect `docs/engineering/RELEASE_READINESS.md` |

## Getting help

- **Bugs and reproducible wrong results:** open an issue using the bug report form
  at <https://github.com/kmm405sa-cyber/ctxproof/issues>.
- **Feature requests:** open an issue using the feature request form. Describe the
  verification problem before proposing an interface.
- **Usage questions:** open a bug-form issue with the "Other" or documentation area
  if the documentation did not answer the question; this also helps improve the docs.
- **Security vulnerabilities:** do **not** open a public issue. Follow
  [SECURITY.md](SECURITY.md).

This is a maintainer-led volunteer project, so responses are best-effort. There is
no commercial support, SLA or hosted service.

## What to include

1. Output of `ctxproof --version` and `python --version`.
2. Operating system and `git --version`.
3. The exact command, exit code and sanitized output (`--color never` is helpful).
4. A minimal reproduction - ideally a disposable git repository with the smallest
   files and commits that show the problem.
5. For rule quality issues: the rule ID, why the finding is wrong or missing, and
   whether the code is a false positive or a missed detection.

**Never include real secrets, tokens, private keys or confidential code** in issues,
logs or fixtures. Rule messages never echo matched secret values, so sanitized
output is usually safe to share, but review it before posting.

## Supported versions

Security and bug fixes target the latest 2.x release. See [SECURITY.md](SECURITY.md)
for the security support table. Older releases may still work but are not actively
maintained.

## Out of scope for support

- Using `--run-checks` safely on untrusted contracts (see
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#run-checks-safety-statement)).
- Operating GitHub Actions, GitLab runners or MCP clients themselves.
- Guaranteeing that a clean `ctxproof` run means code is secure or correct.
