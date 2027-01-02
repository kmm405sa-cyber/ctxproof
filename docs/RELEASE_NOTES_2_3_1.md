# CTXPROOF v2.3.1 Release Notes

**Release Date:** 2027-01-02  
**Tag:** `v2.3.1`  
**Product:** *CTXPROOF — The Independent Verification Layer for AI-Generated Code*

---

## Highlights

`v2.3.1` strengthens measurement transparency and independent verification evidence while keeping the core package 100% free, MIT-licensed, offline-first, and dependency-free (`dependencies = []`).

### 1. Model-Agnostic Exact Byte Accounting & Optional `tiktoken` BPE Support (`ctxproof[tokens]`)
- **`ctxproof context` (`pack`) / `ctxproof_optimize_context`:** Always reports exact UTF-8 byte and character metrics (`baseline_bytes`, `optimized_bytes`, `saved_bytes`, `byte_reduction_percent`, `baseline_chars`, `optimized_chars`, `saved_chars`) alongside cross-model variance disclaimers (`estimator_note`).
- **Selectable tokenizers (`--tokenizer`):**
  - `chars-per-4` (default, zero-dependency fast estimate)
  - `code-aware` (calibrated zero-dependency subword/punctuation/UTF-8 heuristic)
  - `o200k_base`, `cl100k_base`, `p50k_base` (exact OpenAI BPE tokenization via optional `pip install "ctxproof[tokens]"`)
  - `auto` (selects local cached `tiktoken` when available offline; never triggers network downloads)
- **`ctxproof doctor --json`:** Surfaces installed optional tokenizer availability cleanly.

### 2. Independent External Open-Source Benchmarks (`scripts/benchmark_independent.py`)
- Measured across **5 pinned external OSS repositories** (`pallets/click`, `psf/requests`, `go-chi/chi`, `sindresorhus/ky`, `BurntSushi/ripgrep` — `824` tracked files, `207` changed files, `5,361` indexed symbols) plus `ctxproof` (`v2.2.0..v2.3.0`) as a separated internal reference.
- **Packed byte reduction (5 external repos):** `92.97%` – `98.59%` (`96.64%` mean).
- **Exact `o200k_base` BPE token reduction vs. strict raw changed files:** `92.55%` – `98.34%` (`95.98%` mean).
- **Cache speedup:** `1.43x` – `7.39x` on `scan`; `1.35x` – `5.07x` on `build_symbol_map`; peak Python heap `64.43` – `68.79 MB`.
- **Quantified cross-model variance:** Documents exact heuristic under-/over-estimation errors on real repos (`-23.19%` on Rust with `chars-per-4`) and `1.597x` BPE divergence between `cl100k_base` and `o200k_base` on multilingual UTF-8 text.
- Full methodology, Markdown omitted-index trade-offs, and raw JSON: [docs/engineering/INDEPENDENT_BENCHMARKS.md](engineering/INDEPENDENT_BENCHMARKS.md).

### 3. Security Rule Precision, Supply-Chain & Metadata Alignment
- Eliminated `SP001`/`SP003` false positives on NLP/LLM tokenizer metadata assignments (`tokenizer`, `default_tokenizer`, `tokens`, `token_mode`) via camelCase/snake_case sub-word inspection while preserving real secret identifier coverage (`tests/test_security.py`).
- Updated `scripts/generate_sbom.py` CycloneDX 1.5 metadata to record optional `[tokens]` and `[parsers]`/`[treesitter]` extras cleanly alongside `[signing]` while preserving `"ctxproof:runtime_dependencies": "0"`.
- Synchronized GitHub repository description and docs (`29` rules including `ROT001`–`ROT004`).
