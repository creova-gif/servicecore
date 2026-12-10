# Evaluation & Competitive Benchmarks

## What we measure today (real, enforced)

`src/servicecore/benchmark.py` (re-exported via `evals/`) runs
`run_smb_benchmark` over a 5-site SMB corpus built by
`build_smb_benchmark_corpus`:

- **precision** — fraction of emitted findings that are true positives
- **recall** — fraction of planted defects detected
- **unverified_claims** — findings lacking evidence linkage (must be 0)

CI gate (`.github/workflows/ci.yml` → `python-quality-and-tests`)
asserts `precision == 1.0`, `recall == 1.0`, `unverified_claims == 0`.
Any regression fails the build. The same scorecard is embedded in the
`/defensibility` report via `ClaudeSynthesizer(deterministic_only=True)`
+ `lru_cache` — request path never calls an LLM.

The corpus fixtures are materialized into PDFs by
`.github/workflows/sarif-upload.yml` for SARIF validation.

## Baselines we do NOT yet have (honest gaps)

- No comparison vs. axe-core, Lighthouse, WAVE, or manual audit on the
  same corpus.
- No competitor scan of the same sites to measure relative recall.
- Corpus is 5 SMB sites — too small for statistical claims.
- No latency/cost-per-audit benchmarks.
- No synthetic-vs-production distinction framework yet.

## Methodology rules (adopt now)

1. **Never claim superiority without a same-corpus comparison.** When we
   benchmark a competitor, run it on `evals` fixtures and record raw
   outputs in `benchmarks/results/`.
2. **Version the corpus.** Any corpus change is a PR with rationale;
   results cite the corpus commit.
3. **Distinguish result classes:** synthetic fixture results, lab runs,
   pilot customer runs, production telemetry — label them.
4. **CI gate stays at 100%** until corpus grows; when it does, set
   thresholds explicitly and ratchet, never lower silently.

## Next experiments (research agenda feeds these)

- axe-core differential run on the SMB corpus → recall gap analysis
- corpus expansion to >=50 sites, >=3 verticals (gov, e-commerce,
  healthcare-template) — prerequisite for any marketing benchmark claim
- cost-per-audit instrumentation (Cloud Run + crawler + storage)
- monitor-diff precision: false-regression rate on unchanged sites

## Moat verification

`docs/strategy/moat-register.yaml` records each moat's evaluation
method, baseline, and acceptance threshold. A moat only advances a
maturity level when its `latest_result` cites reproducible evidence.
