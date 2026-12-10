# Competitive Moats — ServiceCore

Status: living document. Every moat claim below is classified on the M0–M6
maturity scale and must be updated when verified evidence changes. Do not
promote a moat past the level its evidence supports.

Maturity scale: M0 hypothesis · M1 research · M2 prototype · M3 verified ·
M4 commercial (paying customers) · M5 compounding · M6 durable.

ServiceCore audits web services for accessibility (WCAG/AODA-mapped rules),
monitors them continuously, and produces signed, reviewable evidence —
reports, SARIF, digests, and a defensibility export.

## Primary moats (prioritized)

### 1. Process power — deterministic verification pipeline — **M3**

**Hypothesis:** generic AI wrappers cannot reproduce a deterministic
scan → evidence → human review → signed export → continuous-monitor loop
with reproducible digests.

**Evidence:** `src/servicecore/` implements the full pipeline: bounded
crawler with crawl-graph capture, rule scanners, review queue,
`AuditBundle` with canonical SHA-256 evidence digest, SARIF 2.1.0 export,
monitor runs with baseline diffing, playbooks, policy evaluation, and
HMAC-signed webhooks. Reproducible benchmark harness lives in
`src/servicecore/benchmark.py` with a CI gate
(`python-quality-and-tests` asserts precision == 1.0, recall == 1.0,
unverified_claims == 0 on the SMB corpus). 220 pytest, `mypy --strict`,
`ruff` all enforced in CI.

**Replication challenge:** a competitor could rebuild scanners in weeks;
the durable part is the evidence/signing/monitor-diff semantics plus the
operational data they accumulate. M3 because the pipeline is verified by
reproducible benchmarks; M4 requires paying customers.

### 2. Compounding operational intelligence — **M2**

**Hypothesis:** per-org history (crawl graphs, component fingerprints,
rule knowledge, playbook outcomes, policy verdicts) becomes more valuable
the longer a customer stays, creating legitimate switching costs without
hostage-taking (exports and digests are portable).

**Evidence:** `audit_graphs` persistence, `/knowledge/components`
registry, `/knowledge/rules`, playbook outcome stats, monitor incidents,
`/ops` metrics, `/defensibility` export. All are org-scoped read models
over accumulated audit history.

**Gap to M3:** component registry is computed per request over the 500
most recent audits — no persistence/materialization yet; graph diffing
across audits and blast-radius queries are deferred. No customer has yet
accumulated enough history to demonstrate compounding value.

### 3. Brand trust — verifiable evidence as the product — **M3**

**Hypothesis:** in accessibility procurement, buyers fear "AI said it's
fine" reports. Signed, digest-verifiable evidence with an honest
limitations register (`docs/VOICE.md`) is itself the differentiator.

**Evidence:** canonical evidence digests + `servicecore verify`, signed
GitHub issue publishing, SARIF export, defensibility report with Scope &
Method + Limitations sections, benchmark scorecard embedded in the
report, THREAT_MODEL.md, ADRs 002–004.

**Honesty constraint:** we do not claim WCAG conformance — automated
detection is documented as a subset of assessment everywhere it appears.

## Secondary moats — assessed, not yet defensible

| Moat | Assessment | Level |
|---|---|---|
| Proprietary resources | Benchmark corpus + rule knowledge base are original but small; no proprietary dataset yet | M1 |
| Switching costs | Real but unproven — depends on moat 2 compounding | M1 |
| Counter-positioning | MIT core + managed service is a real open-core wedge vs. closed incumbents; unvalidated | M1 |
| Network effects | None designed; component registry is per-org, not cross-org. Do not build marketplaces yet | M0 |
| Scale economies | Deterministic-first design (LLM optional, `deterministic_only` mode) keeps inference cost near zero; cost per audit not yet measured | M1 |

## Explicit non-goals

- No cross-customer data pooling without explicit authorization — org
  scoping is enforced at the store layer and tested.
- No "AI-powered" marketing claims. The product's claim is *verified
  evidence*, not model magic.
- No feature that cannot be traced to a customer problem, a moat, or a
  reliability/security requirement (see AGENTS.md policy).

## Replication challenge (2026-12)

| Horizon | What a funded competitor could reproduce |
|---|---|
| 24h | Marketing site, docs, CLI surface |
| 1 week | Scanner rules, SARIF export, basic dashboards |
| 1 month | Crawl graph, monitors, playbooks, policy eval, most of the API |
| 6 months | Signed evidence semantics, digest/defensibility exports, benchmark corpus maturity, operational edge cases |
| Years | Accumulated per-customer operational intelligence, calibration data, trust in the verification standard |

The moat is not the code — it is the *semantics of verified operational
history*. Protect the evidence model, the benchmark corpus, and the
org-scoped knowledge accumulation; everything else is execution.
