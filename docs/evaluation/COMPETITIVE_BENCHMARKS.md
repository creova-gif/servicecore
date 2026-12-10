# Evaluation & Competitive Benchmarks

## What we measure today (real, enforced)

`src/servicecore/benchmark.py` (re-exported via `evals/`) runs
`run_smb_benchmark` over a 16-site SMB corpus (`smb-accessibility-benchmark-v2`)
built by `build_smb_benchmark_corpus`:

- **precision** — fraction of emitted findings that are true positives
- **recall** — fraction of planted defects detected
- **unverified_claims** — findings lacking evidence linkage (must be 0)
- **site_results** — per-fixture predicted/expected/missed/extra rule sets
  for recall-gap attribution

CI gate (`.github/workflows/ci.yml` → `python-quality-and-tests`)
asserts `precision == 1.0`, `recall == 1.0`, `unverified_claims == 0`.
Any regression fails the build. The same scorecard is embedded in the
`/defensibility` report via `ClaudeSynthesizer(deterministic_only=True)`
+ `lru_cache` — request path never calls an LLM.

The corpus fixtures are materialized into PDFs by
`.github/workflows/sarif-upload.yml` for SARIF validation.

## Axe-core differential (R1 harness, opt-in)

`evals/differential.py` (`python -m evals.differential`) runs real
axe-core via Playwright against each HTML fixture's HTML payload and
emits a three-way comparison per site: real axe detections vs. planted
`expected_rule_ids` vs. normalized emitted ids. It reports
`corpus_label_errors` (fixtures whose planted expectations disagree with
real axe) and `normalization_errors` (planted ids dropped by
`scan_html`). Requires `playwright install chromium` + network for the
axe CDN — deliberately outside the CI gate.

## Baselines we do NOT yet have (honest gaps)

- No comparison vs. Lighthouse, WAVE, or manual audit on the same
  corpus (the axe differential covers normalization loss and corpus
  label quality, not competing-engine recall).
- No competitor scan of the same sites to measure relative recall.
- Corpus is 16 SMB sites — expanded but still too small for statistical
  claims.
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

- run `evals/differential.py` on a machine with Playwright browsers →
  record the report under `benchmarks/results/` and classify any gaps
- corpus expansion to >=50 sites, >=3 verticals (gov, e-commerce,
  healthcare-template) — prerequisite for any marketing benchmark claim
  (currently 16 sites across 9 verticals)
- cost-per-audit instrumentation (Cloud Run + crawler + storage)
- monitor-diff precision: false-regression rate on unchanged sites

## Moat verification

`docs/strategy/moat-register.yaml` records each moat's evaluation
method, baseline, and acceptance threshold. A moat only advances a
maturity level when its `latest_result` cites reproducible evidence.
