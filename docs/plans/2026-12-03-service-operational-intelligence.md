# Service Operational Intelligence — Scope Audit & Expansion Plan

Direction brief (2026-12-03): develop a service knowledge layer, dependency
intelligence, operational workflows, policy verification, health analysis,
incident history, and playbooks — on top of the existing architecture, with
enterprise integrations, an operational evaluation framework, outcome metrics,
and defensibility. **Guardrail: no expansion into unrelated service-management
features without customer evidence.**

## 1. Implemented scope audit (as of `e9ee82a`)

| Capability | Where | State |
|---|---|---|
| Deterministic scanning | `scanners.py` (axe-core DOM, pypdf PDF/UA), `crawler.py` same-origin BFS | Live |
| Evidence-bound synthesis | `synthesizer.py` Claude + deterministic fallback, `validate_patch_binding` | Live |
| Signed audit bundles | `exporter.py` SHA-256 digest gate, HTML/PDF/CSV/SARIF/GitHub-md | Live |
| Human review workbench | Next.js triage UI, keyboard-first, bulk approve, severity filters | Live |
| Recurring monitors | `alerts.py`, `/monitors` CRUD, `/monitors/run-due`, Cloud Scheduler | Live |
| Alerting | Signed webhooks (`X-ServiceCore-Signature-256`), retry, replay, per-org secret refs | Live |
| Regression diffing | `diff_bundles` → new/fixed/persistent/reopened, persisted on `MonitorRunRecord` | Live |
| Run history | `monitor_runs` durable rows, tombstones, workbench run view | Live |
| Audit event trail | `audit_events` + `GET /audits/{id}/events`, alert/monitor events | Live |
| GitHub publishing | `github_publisher.py` issues + brand labels, pending-review marker | Live |
| Billing | Stripe webhook (test mode), `AuditTelemetry` cost/margin | Live |
| Ops | `/readyz`, `/metrics/prometheus`, retention pruning, threat model | Live |

## 2. Gap map — brief item → existing assets → missing

| Brief item | Already have | Missing |
|---|---|---|
| Service knowledge layer | `audit_events`, `monitor_runs`, `DiffReport`, digests, rule_id/WCAG/AODA fields | Cross-audit rule-outcome aggregation, knowledge queries, retention policy for knowledge |
| Dependency intelligence | BFS crawl (`affected_pages`), `component_fingerprint`, selectors | Persisted site graph, component registry, impact analysis |
| Operational workflows | Monitors, scheduler, webhooks, replay | Run fencing (T1), failure notify (T2), incident entity, remediation loop automation |
| Policy verification | Implicit rule registry (axe + PDF/UA + WCAG/AODA mapping) | Versioned policy packs, org rules, export-policy checks, drift detection |
| Service health analysis | `run_outcome`, delta counts per run | Health score/trend API, thresholds, anomaly detection |
| Incident history | `alert.*`/`monitor.run_failed` events + run rows | Incident grouping, MTTR, post-incident record |
| Playbooks | Deterministic `RemediationPatch` templates | Rule-keyed reusable playbook library, org-editable, outcome tracking |
| Enterprise integrations | GitHub Issues, SARIF, webhooks, Stripe | Jira/Slack/Teams, ITSM/CMDB, status pages, SSO/SCIM |
| Evaluation framework | `verify_bundle` gate, deterministic scanners, `validate_patch_binding` | Golden datasets, patch-outcome evals, regression suite |
| Ops metrics | `AuditTelemetry` (duration, tokens, cost, margin) | Integration time, recovery time (MTTR), cost per successful op, ops dashboards |
| Defensibility | Evidence trail, integration depth, review gate | Accumulated knowledge stats, validated performance scores |

## 3. Phased roadmap

**Phase 1 — Knowledge & health read layer** (queries over existing data; no new capture)
- `GET /knowledge/rules` — per-rule outcome stats across audits (detections, approvals, regressions, fixes)
- `GET /monitors/{id}/health` — run success rate, regression/fixed trends, current state
- Incident timeline endpoint composing `audit_events` + `monitor_runs`
- Workbench: knowledge panel + health sparklines (brand components already exist)

**Phase 2 — Dependency intelligence**
- Persist crawl graph (pages + links + PDFs) per audit in store
- `GET /audits/{id}/graph`; component-fingerprint registry across audits
- Impact analysis: "selector/rule X affects N pages/components"
- Crawler already bounds scope (`max_pages`/`max_pdfs`) — graph inherits bounds

**Phase 3 — Operational workflows**
- T1 run-claim fencing + T2 `monitor_run.failed` webhook (already in TODOS)
- Incident entity: group regression spikes into incidents w/ open→resolved lifecycle (resolved = next run shows `fixed_count` covering them)
- Playbook library v1: rule-keyed patch templates, org overrides, outcome tracking (did the finding recur?)
- Digest reports: scheduled executive summary via existing report renderer

**Phase 4 — Integrations, eval & metrics**
- Jira/Slack/Teams notification integrations (webhook contract already signed/retryable)
- Golden-set evaluation harness: fixture sites → expected findings → score synthesizer/scanner changes
- Ops metrics endpoint: the four measures below
- Defensibility report export (knowledge depth + integration coverage + eval scores)

## 4. Metrics framework (maps to existing telemetry)

| Measure | Signal | Source |
|---|---|---|
| Service reliability | monitor `run_outcome` success rate, regression-free streaks | `monitor_runs` |
| Operational effort | review decisions per audit, time-to-decide | `FindingReview.signed_at_utc` vs audit creation (events) |
| Integration time | audit created → first published issue / first certified export | `audit_events` timestamps |
| Recovery time (MTTR) | incident open (regression spike) → `fixed_count` covers it | `monitor_runs` + diffs |
| Cost per successful op | `llm_cost_usd` + infra share / certified bundles | `AuditTelemetry` |

## 5. Explicit non-goals (per guardrail)

No ITSM ticketing suite, no CMDB, no service-catalog management, no generic
workflow engine — unless a customer asks. Phases ship behind the existing
org-scoped auth; each phase is its own PR series with tests per AGENTS.md.
