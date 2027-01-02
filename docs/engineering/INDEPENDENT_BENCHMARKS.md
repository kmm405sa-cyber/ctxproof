# CTXPROOF v2.3.1 — Independent External OSS Benchmarks

This document reports reproducible latency, cache speedup, memory consumption, context byte/BPE reduction, and cross-model tokenizer estimation accuracy benchmarks measured against **five pinned, external third-party open-source repositories** (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, and `BurntSushi/ripgrep`) plus `kmm405sa-cyber/ctxproof` as a clearly separated internal reference.

Machine-readable full results: [`benchmark-independent-v2.3.1.json`](benchmark-independent-v2.3.1.json)
Reproducible benchmark runner: [`scripts/benchmark_independent.py`](../../scripts/benchmark_independent.py)

---

## 1. Environment & Methodology

| Property | Measured Value |
|---|---|
| CTXPROOF version | `2.3.1` (`pyproject.toml` core `dependencies = []`) |
| Timestamp (UTC) | `2027-01-02T17:05:27Z` |
| Platform | `Windows-10-10.0.26300-SP0` (`AMD64`, `16` logical CPUs) |
| Python runtime | `3.11.1` |
| Git | `git version 2.56.1.windows.1` |
| Exact BPE verification backend | `tiktoken 0.14.0` (offline cache: `o200k_base`, `cl100k_base`, `p50k_base`) |
| Iterations per timing cell | `3` (after uncached/cold resets for cold timings; populated cache for warm timings) |
| Context packing budget | `--budget 4000` |

### Methodology notes and safeguards
- **Pinned third-party commits:** Repositories are checked out cleanly to fixed `head_sha` commits before measurement (`--base`/`--range` passed as `<base_sha>..HEAD`). No synthetic padding files were added to external repos.
- **Zero-contamination caching:** Cold scans and cold symbol maps write to fresh temporary `VerificationCache` directories on every iteration so no run reuses warm state unintentionally.
- **Strict baseline comparison (`exact_bpe_cross_check` vs `opt_base`):**
  - *Strict raw-file baseline (`_baseline_text_for_changes`):* Exact UTF-8 bytes and `tiktoken` (`o200k_base`, `cl100k_base`) BPE tokens of all changed non-deleted files in the git range, with zero related docs/tests/symbol expansions added.
  - *Unpacked candidate baseline (`optimize_context` metadata):* Raw bytes of all candidate hunks, related test/doc context, symbol snippets, and findings before priority packing.
- **Honest distinction between packed payload and Markdown appendix:** Both the packed payload bytes/tokens (`items[*].content`) **and** full rendered Markdown bytes/tokens (`render_optimized_context(..., fmt="markdown")`, which includes omitted item indices) are reported separately below.

---

## 2. Corpus Summary (`5` External Repositories, `4` Languages)

Across the `5` external repositories (`824` tracked files, `207` changed files in range, `5,361` indexed symbols across Python AST and Go/TypeScript/Rust lexers):

- **Packed context UTF-8 byte reduction (`chars-per-4` default):** `92.97%` – `98.59%` (mean **`96.64%`**).
- **Exact `o200k_base` BPE token reduction (packed payload vs strict raw changed files):** `92.55%` – `98.34%` (mean **`95.98%`**).

| Repository | Language | Range (`base..head`) | Tracked | Changed | Findings | Symbols Indexed | Backend | Rot Issues |
|---|---|---|---|---:|---:|---:|---|---|
| [`pallets/click`](https://github.com/pallets/click) | Python | `4f776f2..fb0a8e1` | `234` | `124` | `55` | `1,552` | `python-stdlib-ast` (`145`), lexer (`1`) | `2` |
| [`psf/requests`](https://github.com/psf/requests) | Python | `3c7baaa..c184a0a` | `130` | `9` | `2` | `812` | `python-stdlib-ast` (`37`) | `0` |
| [`go-chi/chi`](https://github.com/go-chi/chi) | Go | `843cbef..7a71d40` | `113` | `8` | `1` | `661` | `ctxproof-lexer-v1` (`91`) | `0` |
| [`sindresorhus/ky`](https://github.com/sindresorhus/ky) | TypeScript | `242c327..1feef4d` | `116` | `30` | `8` | `249` | `ctxproof-lexer-v1` (`99`) | `0` |
| [`BurntSushi/ripgrep`](https://github.com/BurntSushi/ripgrep) | Rust | `d225390..496a9db` | `231` | `36` | `2` | `2,087` | `ctxproof-lexer-v1` (`110`) | `0` |
| `kmm405sa-cyber/ctxproof` *(internal ref)* | Python | `v2.2.0..v2.3.0` (`ad87025`) | `224` | `92` | `12` | `2,226` | `python-stdlib-ast` (`117`) | `7` |

---

## 3. Latency, Cache Speedup & Peak Heap

| Repository | `scan` Cold (ms) | `scan` Warm (ms) | Scan Speedup | Peak Heap (MB) | `map` Cold (ms) | `map` Warm (ms) | Map Speedup | `rot` (ms) | `instructions` (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `pallets/click` | `11,643.57` | `3,333.70` | `3.49x` | `68.79` | `1,073.59` | `747.15` | `1.44x` | `631.67` | `241.54` |
| `psf/requests` | `1,969.84` | `1,377.61` | `1.43x` | `64.43` | `457.72` | `338.19` | `1.35x` | `247.09` | `181.13` |
| `go-chi/chi` | `3,847.30` | `1,435.89` | `2.68x` | `64.72` | `865.42` | `254.71` | `3.40x` | `208.27` | `168.29` |
| `sindresorhus/ky` | `15,565.12` | `2,106.93` | `7.39x` | `65.81` | `1,612.21` | `423.98` | `3.80x` | `215.14` | `171.17` |
| `BurntSushi/ripgrep` | `7,940.10` | `1,959.40` | `4.05x` | `67.62` | `1,937.67` | `381.85` | `5.07x` | `360.09` | `247.41` |
| `ctxproof` *(internal ref)* | `10,443.55` | `2,997.81` | `3.48x` | `71.73` | `1,616.83` | `967.40` | `1.67x` | `660.07` | `219.75` |

> **Observed note on cache behavior:** AST verification cache (`VerificationCache` inside `scan`) currently stores Python AST results (`102` cache hits on `pallets/click`, `3` on `psf/requests`, `36` on `ctxproof`), whereas `build_symbol_map` caches extracted symbols across Python, Go, TypeScript, and Rust (`1.35x`–`5.07x` speedup). Warm `scan` on non-Python repositories benefits primarily from OS filesystem page cache and Git pack caching.

---

## 4. Exact UTF-8 Byte & BPE Token Savings (`--budget 4000`)

Comparing strict raw changed files (`baseline_bpe`) against packed context payloads (`packed_payload`) under both default `chars-per-4` and exact `o200k_base` / `cl100k_base` tokenization:

### 4.1 Model-Agnostic Byte Reduction & Exact `o200k_base` Token Reduction

| Repository | Changed Files Raw Bytes | Unpacked Candidate Bytes | Packed Bytes (`chars-per-4`) | Candidate Byte Reduction | Strict Raw `o200k_base` Tokens | Packed `o200k_base` Tokens (`o200k_base` mode) | Exact `o200k_base` Reduction |
|---|---:|---:|---:|---:|---:|---:|---:|
| `pallets/click` | `961,117` | `1,126,269` | `15,851` | **`98.59%`** | `227,779` | `3,995` | **`98.25%`** |
| `psf/requests` | `120,499` | `151,046` | `5,347` | **`96.46%`** | `28,423` | `1,720` | **`93.95%`** |
| `go-chi/chi` | `198,126` | `226,757` | `15,950` | **`92.97%`** | `53,613` | `3,994` | **`92.55%`** |
| `sindresorhus/ky` | `484,938` | `486,812` | `15,935` | **`96.73%`** | `124,952` | `3,995` | **`96.80%`** |
| `BurntSushi/ripgrep` | `940,286` | `1,026,560` | `15,895` | **`98.45%`** | `241,608` | `4,020` | **`98.34%`** |
| `ctxproof` *(internal ref)* | `1,534,732` | `1,712,775` | `15,938` | **`99.07%`** | `359,340` | `3,996` | **`98.89%`** |

### 4.2 Heuristic Budget Over-/Under-Shooting vs Exact `o200k_base` (on Real Packed Payloads)

When packing under `--budget 4000`, using a character heuristic without `tiktoken` can undercount dense syntax tokens and exceed a strict `4,000` BPE ceiling, or over-estimate verbose prose:

| Repository | `chars-per-4` Packed Estimate | Actual `o200k_base` Tokens | Error vs `o200k_base` | `code-aware` Packed Estimate | Actual `o200k_base` (`code-aware` pack) | Error vs `o200k_base` | `--tokenizer o200k_base` Actual | Error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pallets/click` | `3,990` | `3,971` | `+0.48%` | `3,998` | `3,712` | `+7.70%` | `3,995` | `-0.03%` |
| `psf/requests` | `1,347` | `1,720` | **`-21.69%`** | `1,606` | `1,720` | `-6.63%` | `1,720` | `-0.81%` |
| `go-chi/chi` | `3,997` | `4,843` | **`-17.47%`** | `3,992` | `4,869` | `-18.01%` | `3,994` | `-0.08%` |
| `sindresorhus/ky` | `3,999` | `4,221` | `-5.26%` | `3,993` | `4,177` | `-4.41%` | `3,995` | `-0.03%` |
| `BurntSushi/ripgrep` | `3,997` | `5,204` | **`-23.19%`** | `3,993` | `5,021` | **`-20.47%`** | `4,020` | `-0.55%` |
| `ctxproof` *(internal ref)* | `3,995` | `4,310` | `-7.31%` | `3,998` | `4,163` | `-3.96%` | `3,996` | `-0.13%` |

*(The tiny `-0.03%` to `-0.81%` difference in `--tokenizer o200k_base` reflects BPE boundary joins across `\n\n` separators when items are measured individually during greedy knapsack selection vs joined together.)*

### 4.3 Important Observation: Rendered Markdown Omitted-Index Overhead

`render_optimized_context(..., fmt="markdown")` appends a complete list of omitted candidates (`items_omitted`) after the packed payload for auditability. On large diff windows (`pallets/click`: `531` omitted items; `ctxproof`: `1,102` omitted items), that Markdown appendix adds substantial size compared to raw `items[*].content` (`packed_bytes`):

| Repository | Packed Payload (`chars-per-4`) | Full Markdown (`rendered_markdown_bytes`) | Full Markdown `o200k_base` Tokens | Omitted Items Listed |
|---|---:|---:|---:|---:|
| `pallets/click` | `15,851` B | `100,312` B | `28,851` | `531` |
| `psf/requests` | `5,347` B | `8,647` B | `2,776` | `0` |
| `go-chi/chi` | `15,950` B | `26,366` B | `8,007` | `59` |
| `sindresorhus/ky` | `15,935` B | `34,886` B | `10,636` | `124` |
| `BurntSushi/ripgrep` | `15,895` B | `46,443` B | `15,708` | `200` |
| `ctxproof` *(internal ref)* | `15,938` B | `158,633` B | `48,689` | `1,102` |

When consuming packed context directly into strict LLM context windows, consume `items[*].content` from `--format json` rather than the full human-readable omitted-items appendix in `--format markdown`.

---

## 5. Cross-Model Tokenizer Accuracy & Variance Micro-Benchmark

Even between two encodings from the same provider (`cl100k_base` vs `o200k_base`), multilingual UTF-8 text diverges by **`1.597x`** (`99` vs `62` tokens). Non-OpenAI tokenizers (SentencePiece / proprietary vocabularies) differ further still and do not expose local weights. Comparing zero-dependency heuristics (`chars-per-4`, `code-aware`) against `tiktoken`:

| Sample | UTF-8 Bytes | `chars-per-4` | `code-aware` | `o200k_base` | `cl100k_base` | `p50k_base` | `chars-per-4` Err (`o200k` / `cl100k`) | `code-aware` Err (`o200k` / `cl100k`) | `cl100k / o200k` |
|---|---:|---:|---:|---:|---:|---:|---|---|---:|
| Python AST module | `692` | `173` | `194` | `159` | `158` | `201` | `+8.81%` / `+9.49%` | `+22.01%` / `+22.78%` | `0.994x` |
| Go HTTP middleware | `430` | `108` | `119` | `109` | `106` | `157` | `-0.92%` / `+1.89%` | `+9.17%` / `+12.26%` | `0.972x` |
| TypeScript async client | `791` | `198` | `203` | `171` | `167` | `229` | `+15.79%` / `+18.56%` | `+18.71%` / `+21.56%` | `0.977x` |
| JSON evidence manifest | `597` | `150` | `155` | `167` | `167` | `222` | `-10.18%` / `-10.18%` | `-7.19%` / `-7.19%` | `1.000x` |
| English technical docs | `428` | `107` | `114` | `88` | `89` | `108` | `+21.59%` / `+20.22%` | `+29.55%` / `+28.09%` | `1.011x` |
| Multilingual UTF-8 prose & code | `328` | `57` | `114` | `62` | `99` | `143` | `-8.06%` / **`-42.42%`** | `+83.87%` / **`+15.15%`** | **`1.597x`** |

**Practical takeaways:**
1. **`byte_reduction_percent` (`UTF-8 bytes`) is exact and model-independent** across every provider and CLI run.
2. **Use `pip install "ctxproof[tokens]"`** with `--tokenizer o200k_base` or `cl100k_base` (or `--tokenizer auto` once BPE encodings are cached locally) whenever exact OpenAI BPE budget enforcement is required on dense Rust/Go code or structured JSON.
3. **Zero-dep fallbacks remain offline and predictable:** `chars-per-4` keeps conservative error bounds on ASCII source code (~`1%`–`23%` variance), while `code-aware` avoids severe undercounting on multi-byte UTF-8 prose/comments against `cl100k_base`-class vocabularies.

---

## 6. How to Reproduce Locally

```bash
# With optional tiktoken for exact BPE cross-validation (run once with internet/cache to populate encodings)
pip install -e ".[tokens]"
python scripts/benchmark_independent.py --keep-repos --repos-dir .bench-repos --json-out bench.json

# Offline / zero-dependency run (local synthetic repo + heuristic accuracy only)
python scripts/benchmark_independent.py --local-only --iterations 3 --json-out bench-local.json
```
