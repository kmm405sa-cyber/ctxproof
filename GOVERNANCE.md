# Governance

`ctxproof` is a small, maintainer-led open-source project. This document explains
how decisions are made, who can make them, and how changes to project policy are
recorded. It describes the current reality of the project rather than an aspirational
multi-company foundation.

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| Maintainer | Repository owner ([@kmm405sa-cyber](https://github.com/kmm405sa-cyber), publishing as Riv0Labs) | Final review and merge authority, release approval, security response, governance changes |
| Contributors | Anyone opening issues or pull requests | Bug reports, documentation, rules, tests, reviews and proposals under the [Code of Conduct](CODE_OF_CONDUCT.md) |
| Users | Anyone running the CLI, MCP server or integrations | Feedback, bug reports and reproducible usage reports |

There is currently one maintainer. Additional maintainers may be added by the
existing maintainer after a sustained record of high-quality contributions; the
change is recorded in this file and in the repository history.

## Decision making

- **Bug fixes and documentation corrections** are decided by normal pull request
  review. Small, focused changes with tests are preferred.
- **New rules, formats, commands or configuration keys** start as an issue that
  describes the verification problem, false-positive risk and compatibility impact.
  Accepted changes must include tests, documentation and schema updates where a
  contract changes.
- **Architecture decisions** that affect trust boundaries, determinism, offline
  behavior, dependency policy or compatibility are recorded as ADRs in
  [docs/engineering/ARCHITECTURE_DECISIONS.md](docs/engineering/ARCHITECTURE_DECISIONS.md).
- **Disagreements** are resolved by the maintainer after considering technical
  arguments in the issue or pull request. Security and privacy concerns take
  precedence over feature convenience.
- **Consensus is sought, not required.** The maintainer explains final decisions in
  the relevant issue or pull request.

## Core constraints (not negotiable in 2.x)

Contributions to the core must preserve:

1. Offline operation: no network calls, telemetry, accounts or API keys.
2. Zero third-party runtime dependencies (Python 3.11+ standard library and local `git`).
3. Deterministic outputs for the same repository state and inputs.
4. Read-only defaults: repository code never executes without explicit `--run-checks`
   on a trusted contract.
5. Secret-safe findings: matched credential values are never echoed.
6. Backward compatibility with documented 1.x and 2.x contracts unless a major
   release explicitly says otherwise.

Optional, non-core ideas that require network access, third-party runtimes or
sandboxing are discussed as separate projects or deferred features. They are not
merged into the core package.

## Releases

- Releases follow [Semantic Versioning](https://semver.org/) and are documented in
  [CHANGELOG.md](CHANGELOG.md).
- Only the maintainer creates version tags and publishes releases.
- A release requires: passing local test suite, self-scan at `--fail-on error`,
  wheel and source distribution builds with installed-entry-point smoke tests, JSON
  Schema validation, updated release notes and successful review of the release
  checklist in [docs/engineering/RELEASE_READINESS.md](docs/engineering/RELEASE_READINESS.md).
- Published history is never rewritten. Defects are fixed forward in new commits.
- Hosted CI status is recorded honestly. When hosted CI does not run as part of a
  release validation, the release record states which checks were run locally and
  which were not.

## Security

Security reports follow [SECURITY.md](SECURITY.md). The maintainer triages reports,
keeps the reporter informed, and publishes fixes with a changelog note. Validated
findings and residual risks are tracked in
[docs/engineering/SECURITY_REVIEW.md](docs/engineering/SECURITY_REVIEW.md).

## Changes to this document

Governance changes are made by pull request by the maintainer and noted in
[CHANGELOG.md](CHANGELOG.md) when they affect contributors.
