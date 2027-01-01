<p align="center">
  <img src="assets/banner.png" alt="ctxproof — offline, context-aware verification for every code change" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/kmm405sa-cyber/ctxproof/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.11+" /></a>
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-2ea44f" alt="Zero runtime dependencies" />
  <a href="#design-principles"><img src="https://img.shields.io/badge/network-offline-2ea44f" alt="Offline by design" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
</p>

**ctxproof** is an offline, zero-dependency command-line gate that verifies a code change against its context. It reads a git diff, inspects the surrounding repository, and reports where the change and the codebase disagree: leaked credentials, stale documentation, missing tests, leftover TODO markers, oversized reviews, unreviewed lockfile churn, and repository hygiene gaps. One deterministic score, one exit code, four output formats.

No account. No network calls. No repository code is executed. No dependency tree to audit.

---

## Why ctxproof

Writing code is no longer the bottleneck — verifying it is.

- **66%** of developers say AI-generated answers are *"almost right, but not quite"*, and **45.2%** say debugging AI-generated code is more time-consuming than writing it themselves ([Stack Overflow 2025](https://survey.stackoverflow.co/2025/ai/)).
- **48%** say they trust AI when they can easily validate the answers; only **16%** extend that trust to most tasks that are not important work decisions ([Stack Overflow 2026](https://survey.stackoverflow.co/2026/ai/)).
- **93%** say knowing where an answer came from matters when deciding whether to trust it, and the context they rank most important is project goals (**85%**) followed by the code and documentation itself (**73%**) ([Stack Overflow 2026](https://survey.stackoverflow.co/2026/knowledge/)).
- AI's primary role is as an *amplifier*, magnifying an organization's existing strengths and weaknesses ([DORA 2025](https://dora.dev/research/2025/dora-report/)).
- Pull requests created rose **20.4%** year over year while comments on commits fell **27%** — review attention is not keeping pace with code volume ([GitHub Octoverse 2025](https://github.blog/news-insights/octoverse/octoverse-a-new-developer-joins-github-every-second-as-ai-leads-typescript-to-1/)).
- **28.6 million** new secrets were detected in public GitHub commits in 2025, up **34%** year over year, with AI-assisted commits leaking secrets at roughly **2×** the baseline ([GitGuardian 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)).

`ctxproof` closes the gap at the cheapest possible point: a fast, local check that asks whether a change is **explained, tested, safe, and consistent with the repository around it**.

---

## Demo

<p align="center">
  <img src="assets/demo.png" alt="ctxproof terminal demo showing documentation, secret, hygiene, and test findings" width="100%" />
</p>

The report is produced by running `ctxproof check` against a real working tree with four deliberate problems: a broken documentation link, a Stripe live key, a TODO marker, and a new source module without a matching test.

---

## Quick start

**Requirements:** Python 3.11 or newer and Git.

```bash
# Run straight from source — nothing to install
git clone https://github.com/kmm405sa-cyber/ctxproof.git
cd ctxproof
python -m ctxproof check

# Or install the `ctxproof` command with pip / pipx
pip install git+https://github.com/kmm405sa-cyber/ctxproof.git
ctxproof --version
```

Then run it inside any git repository:

```bash
ctxproof check
```

New to the tool? Print the help, browse the catalog, or inspect a single rule:

```bash
ctxproof --help
ctxproof rules
ctxproof explain SP001
```

---

## Usage

### 1. Verify uncommitted work

```bash
ctxproof check
```

Compares the working tree with `HEAD`. Staged changes, unstaged edits, and untracked files are all included.

### 2. Gate staged changes before a commit

```bash
ctxproof check --staged --fail-on warning
```

Compares the index with `HEAD` — ideal for a pre-commit hook.

### 3. Verify a feature branch or pull request

```bash
ctxproof check --base origin/main --format markdown --output ctxproof.md
```

Checks everything reachable from the merge-base with the base ref, including working-tree edits and untracked files.

### 4. Verify a commit range

```bash
ctxproof check --range v1.2.0..HEAD --format json
```

Passes the range directly to `git diff` (two-dot and three-dot ranges both work).

### 5. Use it as a CI gate

```yaml
name: ctxproof

on: [pull_request]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/kmm405sa-cyber/ctxproof.git
      - name: Run ctxproof
        run: >-
          ctxproof check --base origin/${{ github.base_ref }} --fail-on error
          --format markdown --output ctxproof.md
      - name: Publish job summary
        if: always()
        run: cat ctxproof.md >> "$GITHUB_STEP_SUMMARY"
```

### Command reference

| Command / option | Description |
|---|---|
| `ctxproof check` | Verify the working tree against `HEAD` (default) |
| `--staged` | Verify the index against `HEAD` |
| `--base REF` | Verify everything since the merge-base with `REF` |
| `--range SPEC` | Verify a range passed to `git diff` (for example `main..HEAD`) |
| `--format text\|json\|markdown\|sarif` | Output format (default: `text`) |
| `--fail-on error\|warning\|info\|never` | Lowest severity that fails the run (default: `error`) |
| `--color auto\|always\|never` / `--no-color` | ANSI color control for text output |
| `-o, --output PATH` | Write the report to a file instead of stdout |
| `--config PATH` | Use a specific config file instead of `.ctxproof.toml` |
| `-C, --directory PATH` | Run as if `ctxproof` started in `PATH` |
| `ctxproof rules [--json]` | List the full rule catalog |
| `ctxproof explain RULE_ID` | Show details and remediation for one rule |
| `ctxproof init [--force]` | Create a starter `.ctxproof.toml` |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings at or above the `--fail-on` threshold |
| `1` | One or more findings at or above the threshold |
| `2` | Usage, git, or configuration error |

---

## What it checks

Sixteen deterministic rules across seven families. Every rule reads the diff plus the repository snapshot; nothing is guessed from commit messages or network services.

| Rule | Severity | Family | What it catches |
|---|---|---|---|
| `SP001` | error | Security & secrets | Credential formats and secret-like assignments in added lines (value never echoed) |
| `SP002` | error | Security & secrets | Changes to `.env*`, private keys, keystores, and credential stores |
| `SP003` | warning | Security & secrets | Long, high-entropy literals assigned to key-like names |
| `DOC001` | error | Documentation & context | Broken relative Markdown links and images in changed docs (case-exact) |
| `DOC002` | warning | Documentation & context | Docs that still mention a symbol removed by the change |
| `DOC003` | info | Documentation & context | Source changed without a documentation update |
| `DOC004` | warning | Documentation & context | Docs that still advertise a removed CLI flag |
| `DOC005` | warning | Documentation & context | Unchanged docs still linking to deleted or moved files |
| `TST001` | warning | Tests | Changed source module with no matching test file in the repository |
| `TST002` | warning | Tests | Deleted test files, or tests renamed to non-test paths |
| `QLT001` | error | Code hygiene | Unresolved merge conflict markers |
| `QLT002` | warning | Code hygiene | TODO / FIXME / HACK / XXX markers and unimplemented stubs |
| `QLT003` | warning | Code hygiene | Debugger statements and breakpoints (`breakpoint()`, `debugger;`, `pdb`, `binding.pry`, …) |
| `RSK001` | warning | Change risk | Changes above the configured file or line limits (defaults: 15 files, 400 lines) |
| `DEP001` | info | Dependencies | Lockfile changed without its manifest (`package-lock.json` → `package.json`, `go.sum` → `go.mod`, `packages.lock.json` → `*.csproj`, …) |
| `REPO001` | warning | Repository | Repository with no root README |

Run `ctxproof explain <RULE_ID>` for the full summary and remediation of any rule.

---

## Configuration

Create a starter file with `ctxproof init`:

```toml
# .ctxproof.toml
[ctxproof]
ignore = []              # rule IDs to skip, e.g. ["DOC003", "SP003"]
exclude = []             # shell-style globs, e.g. ["dist/*", "vendor/**", "docs/legacy/*"]
max_files = 15           # RSK001 file-count limit
max_lines = 400          # RSK001 changed-line limit
```

- **`ignore`** — rule IDs (case-insensitive) that are skipped entirely.
- **`exclude`** — globs matched against repository paths. `*` also matches `/`, and a trailing slash is shorthand for a directory subtree (`vendor/` becomes `vendor/*`). Excluded paths are removed from the change set before rules and metrics run.
- **`max_files` / `max_lines`** — positive integers used by `RSK001`.

Configuration is validated strictly: unknown keys, unknown rule IDs, wrong types, or malformed TOML exit with code `2` and a clear message.

---

## Output formats

| Format | Best for | Notes |
|---|---|---|
| `text` | Humans and terminals | Aligned findings, severity badges, optional ANSI color (`NO_COLOR` respected) |
| `json` | Scripts and dashboards | Stable schema (`schema: 1`) with tool metadata, diff info, summary, and findings |
| `markdown` | PR comments and `$GITHUB_STEP_SUMMARY` | Result header, metrics table, and one section per finding |
| `sarif` | Code-scanning dashboards and CI security tools | SARIF 2.1.0 with all 16 rule descriptors, `ruleIndex`, and file/line locations |

Every finding in JSON carries the same shape:

```json
{
  "rule": "SP001",
  "severity": "error",
  "category": "security",
  "title": "Hardcoded secret in added line",
  "file": "src/config.py",
  "line": 4,
  "message": "possible Stripe secret key added (value hidden)",
  "fix": "Remove the credential from the change and load it from the environment or a secret manager."
}
```

### Scoring

Each run produces a deterministic score from `0` to `100`:

```
score = max(0, 100 − 15 × errors − 5 × warnings − 1 × infos)
```

| Score | Grade |
|---|---|
| 90–100 | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| 0–59 | F |

The score is informational; pass/fail is decided only by `--fail-on`.

---

## How it works

<p align="center">
  <img src="assets/architecture.png" alt="ctxproof architecture: git diff sources feed a parser, context-aware rule engine, report builder, and four outputs" width="100%" />
</p>

1. **Collect** — `gitio` runs read-only git commands for the selected mode (`worktree`, `staged`, `base`, or `range`) and adds untracked files as new file changes.
2. **Parse** — `diffparse` turns `git diff --unified=0` output into file changes with status, rename information, binary flags, and line-numbered added/removed lines.
3. **Snapshot context** — `context` lists repository files through `git ls-files` and lazily reads only the files a rule needs.
4. **Verify** — each rule combines the change set with repository context: line-level patterns for secrets and hygiene, transient symbol/flag analysis for documentation drift, naming-convention test lookup, case-exact path resolution for links.
5. **Report** — findings are deduplicated, sorted deterministically, filtered by `ignore`/`exclude`, scored, and rendered.

### Design principles

- **Offline and read-only** — no network calls, no telemetry, no repository code execution. `git diff` runs with `--no-ext-diff`, `--no-textconv`, and `--no-color`; the only writes are an explicit `--output` file or `ctxproof init`.
- **Zero dependencies** — standard library only. Python 3.11+ (for `tomllib`). No virtual environment required to run from source.
- **Deterministic** — the same repository state produces identical findings, order, score, and output. No timestamps, randomness, or environment-dependent ordering.
- **Secret-safe** — `SP001` and `SP003` never include the matched value in any output format.
- **Cross-platform** — written for Linux, Windows, and macOS, with a CI workflow covering all three; path resolution for documentation links compares exact case so Windows and macOS behave like GitHub.
- **Honest by default** — heuristics are documented, limits are configurable, and `--fail-on` separates advisory findings from blocking ones.

---

## Limitations

`ctxproof` is a deterministic heuristic gate, not a compiler or a formal verifier.

- Secret detection is pattern and entropy based; it cannot prove the absence of secrets. Use it alongside full-history secret scanning.
- Code analysis is line-oriented, not AST- or data-flow-aware. A definition keyword inside a string or comment can produce a false positive; ignore or exclude as needed.
- Test mapping relies on naming conventions per language (documented in the rule catalog). Custom test layouts may need a different filename or an `ignore` entry.
- Documentation drift covers relative Markdown links, removed definitions in 18 source extensions, removed `--flags`, and links to deleted or moved files. It does not parse reStructuredText or AsciiDoc link syntax, check heading anchors, or validate prose.
- Historical documents (changelogs, migration guides, release notes) are excluded from symbol, flag, and deleted-link drift checks by filename prefix.
- Only the current diff is checked. For legacy repositories, use `ignore` and `exclude` to phase rules in.
- Messages are English-only.

---

## Engineering

- **Test suite:** 113 unit and integration tests using only `unittest`. Rule tests run against disposable real git repositories, covering worktree, staged, merge-base, range, untracked, binary, and empty-repository cases.
- **Local verification:** the full suite passes on Windows with Python 3.11, and the packaged CLI was installed and smoke-tested in an isolated virtual environment.
- **CI workflow:** `.github/workflows/ci.yml` defines a test matrix for Ubuntu with Python 3.11, 3.12, and 3.13 plus Windows and macOS with Python 3.12, a pull-request self-check, and a package-install smoke test.

```bash
python -m unittest discover -s tests -t . -v
```

Project layout:

```text
ctxproof/
├── ctxproof/
│   ├── cli.py          # command-line interface, exit codes
│   ├── scanner.py      # orchestrates collection, rules, report
│   ├── gitio.py        # read-only git integration
│   ├── diffparse.py    # unified diff parser
│   ├── context.py      # lazy repository snapshot for rules
│   ├── mdlinks.py      # Markdown link extraction and resolution
│   ├── catalog.py      # rule catalog (single source of truth)
│   ├── config.py       # .ctxproof.toml loader and validation
│   ├── model.py        # data model, scoring, report
│   ├── render.py       # text, JSON, Markdown, SARIF renderers
│   └── rules/          # security, documentation, tests, hygiene, risk
├── tests/              # 113 unittest tests
├── docs/REPORT.md      # engineering report
├── assets/             # banner, architecture, demo
└── .github/workflows/  # CI workflow
```

---

## Documentation

- [Engineering report](docs/REPORT.md) — problem analysis, design decisions, rule rationale, security model, validation, limitations, and roadmap.
- [Changelog](CHANGELOG.md) — release history.
- [Contributing guide](CONTRIBUTING.md) — development setup, project layout, and how to add a rule.
- [Security policy](SECURITY.md) — private vulnerability reporting and the security model.

---

## License

MIT © 2026 Riv0Labs. See [LICENSE](LICENSE).
