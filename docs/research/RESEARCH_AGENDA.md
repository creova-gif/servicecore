# Research Agenda — ServiceCore

Research runs alongside engineering, not after it. Every initiative
below follows: literature/prior-art review → hypothesis → method →
reproducible prototype → baseline comparison → documented result →
commercial applicability decision. Negative results get recorded too.

## Active questions

### R1 — Detection recall vs. rule coverage
**Question:** which accessibility defect classes does the current rule
set miss that competitors catch (axe-core parity gaps)?
**Method:** differential run of axe-core on the eval corpus; classify
each delta as true-positive-gap vs. intentional-scope.
**Output:** prioritized rule backlog + corpus additions.
**Status:** harness shipped — `evals/differential.py` runs real axe-core
via Playwright on each HTML fixture and classifies corpus label errors
vs. normalization drops (per-site results now in `BenchmarkResult`).
Corpus expanded 5→16 sites (v2). Execution pending: needs
`playwright install chromium` + CDN access on a dev machine; record the
report under `benchmarks/results/` when run.

### R2 — Component fingerprint stability
**Question:** how stable are `component_fingerprint` values across
re-renders/deploys of the same component? Registry value depends on it.
**Method:** fingerprint the same corpus sites across N scans with
controlled markup drift; measure collision/drift rates.
**Output:** fingerprint algorithm revision or documented tolerance.
**Status:** not started.

### R3 — Monitor-diff precision
**Question:** what is the false-regression rate of baseline diffing on
unchanged sites (dynamic content, A/B tests, cookie banners)?
**Method:** run monitors twice on stable fixtures; measure diff noise.
**Output:** diff-suppression rules or confidence scoring.
**Status:** not started — needs stable fixtures first.

### R4 — Cost per verified audit
**Question:** what does one audit cost end-to-end (compute, crawl
fetches, storage, optional LLM)?
**Method:** instrument `audit_price_usd` telemetry + Cloud Run metrics;
report distribution over corpus.
**Output:** unit-economics input for pricing (see BUSINESS_MODEL.md).
**Status:** telemetry field exists; measurement not instrumented.

### R5 — Evidence-pack persuasion
**Question:** does the defensibility report + signed bundle change
buyer/procurement behavior vs. a PDF accessibility statement?
**Method:** design-partner interviews; track whether evidence pack is
requested/cited in their procurement.
**Output:** M4 evidence for MOAT-BRAND-TRUST.
**Status:** blocked on first design partners.

## Explicitly out of scope (for now)

- Cross-org data pooling / federated learning — privacy review required,
  no customer demand yet (MOAT-NETWORK-EFFECTS stays M0).
- LLM-generated remediation code — not part of the verified-evidence
  claim; would need its own evaluation harness before shipping.
- Auto-remediation without human review — violates the review-queue
  invariant that the whole evidence model rests on.
