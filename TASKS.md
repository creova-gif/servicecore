# servicecore — Execution Checklist

## Wave 1: Day 1–5 Setup
- [x] Set up `src/servicecore/` (`schemas.py`, `scanners.py`, `synthesizer.py`, `exporter.py`, `cli.py`) and `evals/` (`corpus.py`, `runner.py`)
- [x] Lock initial wedge (AODA/WCAG Web & Doc Accessibility Audit — `ROW-01` Option B)
- [x] Build CLI taking a target URL/PDF, running Playwright/axe-core + `pypdf` PDF/UA inspector + Claude synthesis + SHA-256 verify/diff, and exporting PDF/GitHub issues
- [x] Run on 5 deterministic SMB site/PDF benchmark fixtures (`evals/runner.py`: precision 1.0, recall 1.0, 0 unverified claims)

## Wave 2: MVP & Eval Gate
- [x] Write ADR-001 in `docs/adr/001-dual-engine-evidence-architecture.md`
- [x] Implement core pipeline + deterministic unit/eval tests (`pytest`, `mypy --strict`, `ruff check`)
- [x] Implement Wave 2–3 FastAPI (`src/servicecore/api.py`), Next.js Workbench (`workbench/`), `DESIGN.md`, `Dockerfile`, `cloudrun.yaml`, and CI (`.github/workflows/ci.yml`) (`T6`, `D1`–`D2`)

## Wave 3: Launch & Design Partner Validation
- [x] Publish clean README with reproducible benchmark numbers and E2E pipeline verification (`tests/test_e2e_pipeline.py`)
- [x] Package `0.1.0` release (`LICENSE`, `CHANGELOG.md`) and offline design-partner demo script (`scripts/demo_partner_audit.py`, `tests/test_demo_partner.py`)

## Wave 4: Full Product Engineering & Scope Expansion
- [x] Multi-page & PDF crawler for site-wide WCAG 2.2 AA / AODA discovery with bounded page/PDF traversal
- [x] Regression diff API (`GET /audits/{audit_id}/diff?baseline_id=...`) + Workbench regression comparison UI (`+N new`, `-N resolved`, `N persisting`, `N reopened`)
- [x] GitHub issue publisher for exporting approved/edited remediation findings directly to repository issues

## Wave 5: Recurring Monitoring, Crawl Integration & GitHub Publishing
- [x] Integrate `crawl`, `max_pages`, and `max_pdfs` options into Live API audit creation and Workbench scan form (api.py:149-161, 482-484; `WorkbenchLayout.tsx` `crawlEnabled`/`monitorCrawl`)
- [x] Add Workbench inline GitHub issue publishing workflow with ephemeral token handling and created issue links (`publishAuditToGitHub` api.ts:283, `DecisionCanvas` repo/token inputs + `publishedIssues` links)
- [x] Add recurring scheduled audit monitoring and webhook/notification triggers for regression alerts (mechanism exists: `run_due_monitors` + signed `dispatch_webhook_alert` on `new_regressions`; autonomous trigger tracked in Wave 19)

## Wave 6: Recurring Monitors UI, SARIF 2.1.0 Export & CLI Verify/Diff
- [x] Add Workbench Recurring Monitors UI (`MonitorSchedule`/`MonitorRunResult` types, `fetchMonitors`/`createMonitor`/`runMonitor` API client + unit tests, collapsible Monitors panel with create form and `"Run Now"` baseline diff integration)
- [x] Add SARIF 2.1.0 export formatter (`src/servicecore/sarif.py`, `GET /audits/{audit_id}/export/sarif`, api.py:1010) for GitHub Code Scanning / CI ingestion
- [x] Expose `servicecore verify` and `servicecore diff` CLI subcommands for offline SHA-256 evidence digest verification and baseline regression diffing (cli.py:143-148)

## Wave 7: Autonomous Monitor Scheduler, Webhook Alerts & SARIF CI Parity
- [x] Add background monitor scheduler trigger to automatically execute due `MonitorSchedule` jobs on cadence (folded into Wave 19 per CEO review 2026-11-30)
- [x] Add signed webhook regression alert delivery when a scheduled monitor run detects `new_regressions` (`dispatch_webhook_alert`, `X-ServiceCore-Signature-256`); Slack/email channels tracked in Wave 19
- [x] Add GitHub Actions SARIF upload workflow (`github/codeql-action/upload-sarif`) consuming `servicecore` SARIF 2.1.0 output for PR Code Scanning annotations (tracked in Wave 19)

## Wave 8–9: Enterprise Hardening, Pagination, Metrics & Modularity
- [x] Enable SQLite WAL mode with busy timeout and foreign-key enforcement for concurrent persistence safety
- [x] Add token `exp` TTL validation, security response headers, `X-Request-ID` propagation, structured JSON logging, and sliding-window rate limiting
- [x] Add `/readyz` readiness and `GET /metrics` observability probes alongside paginated `/audits` and `/monitors` list endpoints
- [x] Harden multi-page crawler with URL canonicalization and crawl budget guards, decompose Workbench UI into modular components, and add `container-build-validation` CI job

## Wave 10: Monitor Lifecycle CRUD, CSV Export & Keyboard Hook Extraction
- [x] Add `PATCH /monitors/{monitor_id}` and `DELETE /monitors/{monitor_id}` lifecycle CRUD endpoints and Workbench monitor controls
- [x] Add formula-safe CSV export (`GET /audits/{audit_id}/export/csv`) and Workbench `"Download Bundle JSON"` / `"Download CSV"` export actions
- [x] Extract Workbench keyboard triage shortcuts into a dedicated hook with expanded unit test coverage

## Wave 11–13: Webhook Signing, Audit Deletion, Guardrails & Executive Summary
- [x] Add outbound webhook HMAC-SHA256 signing, `DELETE /audits/{audit_id}` with org-scoped persistence, and concurrent SQLite WAL stress verification tests (Wave 11)
- [x] Add monitor SSRF-on-write validation, 1 MiB request body-size DoS guard, `monitors-run-due` CLI subcommand, and two-click inline delete confirmation in `HeaderBar` / `MonitorsPanel` (Wave 12)
- [x] Add `GET /audits/{audit_id}/summary` lightweight executive counts endpoint, `verify_webhook_signature` (`X-ServiceCore-Signature-256` / `X-ServiceCore-Event`), Workbench Queue search filtering, and `?` keyboard shortcuts dialog (Wave 13)

## Wave 14: Bulk Evidence-Bound Triage, Thread-Safe InMemory Store & Focus Restoration
- [x] Add `POST /audits/{audit_id}/findings/bulk-review` (evidence-bound bulk approval), thread-safe `InMemoryAuditStore`, Workbench `"Approve All Bound"` action, and shortcuts dialog focus restoration (Wave 14)

## Wave 15–16: Chain-of-Custody Audit Events & Enterprise API Reference
- [x] Add immutable compliance event trail (`GET /audits/{audit_id}/events`) for finding reviews, bulk reviews, certified exports, and GitHub publishing (Wave 15)
- [x] Publish `docs/API.md` enterprise API reference, document `SERVICECORE_RATE_LIMIT_PER_MINUTE` / `SERVICECORE_ENABLE_DOCS` in `.env.example` & `README.md`, and link `docs/API.md` in `README.md` (Wave 16)

## Wave 17: Prometheus Metrics, Replay-Safe Webhook Verification & Workbench Triage Unit Suite
- [x] Add `GET /metrics/prometheus` Prometheus text-format scrape endpoint (`src/servicecore/api.py`)
- [x] Add `X-ServiceCore-Timestamp` replay-window protection (`max_age_seconds=300`) to `sign_webhook_payload`, `verify_webhook_signature`, and `dispatch_webhook_alert` (`src/servicecore/alerts.py`)
- [x] Extract Workbench triage utilities (`workbench/src/lib/triage.ts`) with unit test suite and update `docs/API.md`, `CHANGELOG.md`, and `TASKS.md`

## Wave 18: Online SQLite Backup/Integrity Verification & Operations Runbook
- [x] Add `SQLiteAuditStore.backup` and `servicecore backup --db-path ... --out ...` with `PRAGMA integrity_check` verification
- [x] Publish `docs/OPERATIONS.md` covering probes/observability, online SQLite WAL backup/DR, secret rotation, and incident response, and link it in `README.md`, `CHANGELOG.md`, and `TASKS.md`

## Wave 19: Monitor Autonomy, Alert Delivery Durability & Retention (CEO review 2026-11-30, SELECTIVE EXPANSION; spec-review r1+r2 amendments applied)
- [x] Per-monitor alert config (E1): `webhook_url` + `webhook_secret_ref` on `MonitorSchedule` (schemas.py:181) AND on `CreateMonitorRequest` + `UpdateMonitorRequest` + Workbench create-form fields; SSRF-on-write validation for stored `webhook_url` symmetric with `target_url` (api.py:587-592); PATCH uses `model_fields_set` tri-state (absent = keep, `null` = clear, value = set — both webhook fields clearable); secret resolution `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>` env (org-namespaced; `<ORG>` = uppercase hex of org_id bytes; ref charset `[A-Z0-9_]+`) → global `SERVICECORE_WEBHOOK_SECRET` → unsigned; stored config is the default, a per-call `webhook_url`/`webhook_secret` pair overrides it for *all* monitors in that run (current single-URL semantics)
- [x] Per-monitor failure isolation in `run_due_monitors`: wrap each monitor's scan/diff/dispatch in try/except, continue the loop — one bad monitor must never silently skip later cadences; failed runs write a `monitor_runs` row (`run_outcome='failed'`, `audit_id` NULL — no audit event, nothing to attach to); on failure update `last_run_at_utc` (prevents every-tick retry storms) but leave `baseline_audit_id` unchanged
- [x] Paginate `list_monitors_for_org` inside `run_due_monitors` (default limit=50 silently skips monitors beyond 50 per org, alerts.py:178)
- [x] External scheduler trigger (D3: external-only — Cloud Run scale-to-zero makes in-process timers silently non-firing): `X-Scheduler-Key` is an *alternative* authn for `POST /monitors/run-due` only, checked when no `Authorization` header is present — a valid per-org key (env `SERVICECORE_SCHEDULER_KEY_<ORG_ID>`; org_id→env normalization: uppercase, non-alphanumeric → `_`; rotated by redeploy) authenticates as that org without a bearer token, resolving `org_id` and its rate-limit key; invalid/missing key → 401; bearer path unchanged; one Cloud Scheduler job per org (D4). Document Cloud Scheduler → `POST /monitors/run-due` in `docs/OPERATIONS.md` (fix :100's "or Cloud Scheduler" CLI claim; add deadline/concurrency note — runs execute synchronously so the Scheduler attempt deadline must exceed worst-case monitor count × audit time, and non-2xx retries can double-run since `last_run_at_utc` is set post-scan) + `gcloud scheduler jobs create http` example block in `cloudrun.yaml`. Deployment prerequisites to flag: Cloud Run leg assumes `SERVICECORE_DB_PATH` on a mounted volume — on ephemeral SQLite, cold starts wipe cadence state and every trigger runs every monitor; WAL-mode SQLite is unsafe on FUSE-backed mounts (GCS FUSE locking) — name NFS/Filestore or flag it. Cron + `monitors-run-due` CLI is self-hosted persistent-disk only (already documented OPERATIONS.md:98-112)
- [x] Alert delivery observability (E2): capture `dispatch_webhook_alert` result in `run_due_monitors` (currently ignored, alerts.py:218-223); record `alert.delivered`/`alert.failed` audit events keyed to the run's real `audit_id` with `signed: bool` + `{payload, webhook_url, attempts}` JSON in `detail` under actor `"system:monitor-scheduler"`; `servicecore_monitor_alert_failures_total` emitted on `GET /metrics/prometheus` from the `monitor_runs.alert_outcome` column (indexed COUNT, survives audit pruning)
- [x] Bounded webhook retry (E9): ≤3 total attempts with exponential backoff inside `dispatch_webhook_alert` on `httpx.HTTPError` + non-2xx; `SSRFBlockedError` during dispatch records `alert.failed` (delivery failure, run still succeeded) without retry; `servicecore alert-replay <event_id> --db-path` CLI replays a recorded `alert.failed` (adds `get_event(event_id)` to `AuditStore`; success records `alert.delivered`; event pruned with its audit → clear error)
- [x] Alert channels (E3, scoped by D5): no new fields — `webhook_url` may point at a Slack incoming webhook or an email-gateway URL (Zapier/SES inbound) and receives the standard signed `RegressionAlertPayload`; verified by contract tests + documented in `docs/API.md`
- [x] Monitor run persistence (E4): `save_monitor_run`/`list_monitor_runs` on `AuditStore` Protocol + `InMemoryAuditStore`/`SQLiteAuditStore` + org-scoped runs table (`monitor_id`, `org_id`, `run_at`, `audit_id` nullable, `run_outcome` `ok|failed`, diff summary, `alert_outcome` `none|delivered|delivered_unsigned|failed`, `pruned` flag); `GET /monitors/{monitor_id}/runs` with `limit`/`offset` like other list endpoints; Workbench run-history panel renders `pruned` as "audit pruned" not a link; manual `POST /monitors/{id}/run` also writes a `monitor_runs` row and dispatches alerts when configured
- [x] Audit retention (E5): `prune_audits` on `AuditStore` + `servicecore prune-audits --older-than --db-path`; deletes audits with `bundle.created_at_utc` older than N days that are unsigned (`bundle.evidence_digest is None` after deserializing `bundle_json`) AND not referenced by any monitor's `baseline_audit_id`; cascade-deletes their `audit_events` (same as `delete_audit`, store.py:277-280) and sets `monitor_runs.pruned` on affected run records (keeps `audit_id`)
- [x] Ops UX (E8): next-run ETA on Workbench monitor rows (`cadence_hours − elapsed`) + `servicecore monitors-run-due --dry-run` preview flag
- [x] GitHub Actions SARIF upload workflow `.github/workflows/sarif-upload.yml` via `codeql-action/upload-sarif`: fixture-materialization step writes an evals-corpus `pdf_bytes` fixture to a temp file (corpus is in-memory only — evals/corpus.py:62-137) → `servicecore audit <file>` → sign as ci-bot → `servicecore sarif` → upload (Wave 7 remainder; `ClaudeSynthesizer` degrades to deterministic templates without `ANTHROPIC_API_KEY` — verify at implementation)
- [x] Wave 19 docs & tests: deterministic unit tests per item (AGENTS.md §3), `docs/API.md` (`/monitors/{id}/runs`, `X-Scheduler-Key`), `CHANGELOG.md`, `docs/OPERATIONS.md` + `README.md` (`alert-replay`, scheduler ops) updates per Waves 16–18 convention

Implementation sequence (0I temporal interrogation, 2026-11-30):
1. Hour 1 — foundations: schema + request-model fields (schemas.py:181, api.py:154-170), tri-state PATCH, `AuditStore` Protocol additions (`save_monitor_run`, `list_monitor_runs`, `prune_audits`, `get_event`), `monitor_runs` table + InMemory/fake mirrors.
2. Hours 2-3 — core: `run_due_monitors` restructure (pagination, per-monitor isolation, run rows on both paths, `last_run_at_utc`-on-failure); retry inside `dispatch_webhook_alert`; `alert.*` event recording; `webhook_secret_ref` resolution chain; `X-Scheduler-Key` auth branch (checked only when `Authorization` absent — `CurrentTenant` is a FastAPI dependency, so the scheduler path needs a sibling dependency that yields a tenant from the key).
3. Hours 4-5 — integration: extract the shared run-execution helper so manual `POST /monitors/{id}/run` and the due-run loop share scan/diff/dispatch/run-record logic; Prometheus COUNT from `monitor_runs.alert_outcome`; prune cascade + `pruned` flag; Workbench types/client/fields/panel/ETA.
4. Hour 6+ — polish/tests: deterministic tests (inject `client` + `now` — both already parameterizable), fixture materialization for SARIF CI, OPERATIONS.md corrections + scheduler/deadline/FUSE sections.
Effort: human-team ~3–5 days / CC+gstack ~2–4 hrs. Blockers: none internal; Cloud Run durable-DB prerequisite is deployment-side (flagged).

Post-review amendments (2026-11-30, verified against code — apply over inline bullets):
- A1 Pagination mutation: `list_monitors_for_org` orders `updated_at_utc DESC` (store.py:372) and each run's `save_monitor` bumps it — materialize the full due-monitor id list BEFORE executing any run; do not stream pages while mutating.
- A2 Bound per-invocation work: Cloud Run request timeout is 300s (cloudrun.yaml:29) — process at most `max_runs` due monitors per trigger (default 10); remaining due monitors run on the next scheduler tick. Serial crawls inside one request are the dominant feasibility risk.
- A3 Response contract: `POST /monitors/run-due` returns `list[MonitorRunRecord]` (audit_id nullable, includes `run_outcome`) — `MonitorRunResult.audit` is non-optional (schemas.py:200) and cannot represent failed runs; CLI prints per-monitor outcomes, not just audit_ids.
- A4 Secret resolution fails closed: when `webhook_secret_ref` is configured but `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>` is absent → `alert.failed` event, no send. Never degrade a configured signature to unsigned silently.
- A5 Scheduler-key env hygiene: fail startup loudly on normalized-name collisions (`org-a` vs `org_a` → same `SERVICECORE_SCHEDULER_KEY_` name) and on duplicate key values across orgs; document "scheduler auth supports ops-provisioned orgs" in OPERATIONS.md/THREAT_MODEL.md (env-var keychain is scaffolding; DB-backed per-org secrets is the trajectory).
- A6 Wording: failed run sets `last_run_at_utc` → retries at the next *cadence boundary*, not the next trigger tick.
- A7 Run-row semantics: insert the `monitor_runs` row at run start; `audit_id` is populated whenever an audit persisted — only pre-audit failures leave it NULL.
- A8 SARIF CI lane: `GET /audits/{id}/export/sarif` gates on `_sign_and_verify_audit` (api.py:1017 — every non-rejected finding needs a signed review). The workflow must produce a fully-signed audit before export (fixture → audit → sign-off → `SERVICECORE_DEV_MODE` + `/dev/token` → export); lane = implementer-verified against existing evals entry points.
- A9 Metrics plumbing: name the count method — extend `get_stats` or add `count_monitor_runs(org_id, alert_outcome)` to the `AuditStore` protocol; wire both `servicecore_monitor_alert_failures_total` and `servicecore_monitor_runs_total{outcome}`.

## NOT in scope (CEO review 2026-11-30)
- Deferred to TODOS.md: monitor run-claim fencing (D7 — expected-path fix lands with async execution), `monitor_run.failed` org-webhook notification (D8 — new event type).
- Rejected: in-process scheduler + org enumeration (E7, moot under D3), dedicated Slack/email transports (D5 — webhook channels only).
- Unchanged: bearer-token tenant auth on all tenant endpoints; signed-webhook HMAC contract; baseline semantics.

## What already exists (verified 2026-11-30)
`run_due_monitors` endpoint + `monitors-run-due` CLI (nothing invokes it on cadence); `dispatch_webhook_alert` with HMAC signing + SSRF validation (return value ignored, alerts.py:218-223); crawl options/Workbench scan form/GitHub publish UI; `GET /audits/{id}/export/sarif` + `servicecore sarif`; `verify`/`diff` CLI; `validate_public_url`; `delete_audit` cascade pattern (store.py:277-280); `get_stats`/Prometheus metrics path.

## Dream state delta
12-month ideal: regressions reach engineers where they already look, with verifiable delivery. After Wave 19: autonomous cadence firing, delivered-and-evidenced alerts, run history, retention, SARIF in GitHub Code Scanning. Remaining delta: async run execution + fencing (scale), run-failure push alerts, DB-backed secrets (self-serve orgs), multi-channel payloads.

## Error & Rescue Registry (approved scope)
- `run_due_monitors` loop: per-monitor exception → rescued; `monitor_runs` row `run_outcome='failed'` + `last_run_at_utc` bump; operator sees runs panel + `monitor_runs_total{outcome=failed}`.
- `dispatch_webhook_alert`: `httpx.HTTPError`/non-2xx → ≤3 attempts backoff → `alert.failed` event; `SSRFBlockedError` → immediate `alert.failed`, no retry; unresolved `secret_ref` → `alert.failed`, no send.
- `X-Scheduler-Key`: missing/invalid → 401 (scheduler marks job failed — loud); name/value collision → startup failure (loud).
- `prune_audits`: per-audit transaction; mid-batch failure → CLI error + partial count; signed/baseline bundles unreachable by predicate.
- `alert-replay`: missing/pruned event → explicit error, exit non-zero.
- SARIF CI: unsigned fixture → `_sign_and_verify_audit` raises `UnsignedFindingError` → workflow fails loud.

## Failure Modes Registry
```
CODEPATH              | FAILURE MODE            | RESCUED? | TEST? | USER SEES?    | LOGGED?
run_due_monitors      | monitor k throws        | Y        | Y     | runs row      | Y
pagination            | >50 due monitors        | Y (A1+A2)| Y     | all eventually| Y
dispatch              | all 3 attempts fail     | Y        | Y     | alert.failed  | Y
auth branch           | bad scheduler key       | Y        | Y     | 401           | Y
prune                 | mid-batch crash         | Y        | Y     | CLI error     | Y
scheduler retry       | double-run same monitor | N (D7)   | N     | dup audit     | Y ← tracked TODO
```
0 CRITICAL GAPS in accepted scope; the N/N row is the approved D7 TODO.

## Scope Expansion Decisions (SELECTIVE EXPANSION)
- Proposed 8: E1,E2,E3,E4,E5,E7,E8,E9. Accepted 7 (all but E7). Deferred 0. Rejected 1 (E7 — moot under D3). Later findings D7/D8 → TODOS.md.

## Diagrams
System architecture, data flow w/ shadow paths, and UI state map are in the CEO review transcript. State machine: monitor run = `due → running → ok|failed`, `failed → due again at next cadence boundary`; run row `audit_id NULL→set` is one-way. Error flow: `dispatch → retry ×3 → alert.failed event → operator → alert-replay`. Deploy seq: `code+schema → env keys → scheduler jobs → verify first trigger`. Rollback: `disable job → revert deploy (additive table/fields inert)`.

## Stale Diagram Audit
TASKS.md + PROJECT_SPEC.md ASCII diagrams — no new drift introduced; OPERATIONS.md :100 "or Cloud Scheduler" claim already flagged for correction in the docs task.

## Implementation Tasks
Synthesized from this review's findings. Run with Claude Code or Codex; checkbox as you ship.

- [x] **T1 (P1, human ~3h / CC ~30min)** — schemas+store — monitor fields, tri-state PATCH, `monitor_runs` table + index `(org_id,monitor_id,run_at_utc)`, protocol methods + InMemory mirror
  - Surfaced by: E1/E4 + A1/A7 — Files: `src/servicecore/schemas.py`, `src/servicecore/store.py` — Verify: `pytest tests/ -k monitor`
- [x] **T2 (P1, human ~4h / CC ~45min)** — run engine — materialize due set, per-monitor isolation, `max_runs` bound, run rows on both paths, shared `execute_monitor_run`
  - Surfaced by: E4 + A1/A2/A3/A10 + D2 (regression test extends tests/test_api.py ~L796) — Files: `src/servicecore/alerts.py`, `src/servicecore/api.py`, `tests/test_api.py` — Verify: isolation + pagination + contract + truncated/remaining_due tests
- [x] **T3 (P1, human ~3h / CC ~30min)** — alert delivery — ≤3-attempt retry, `alert.*` events, fail-closed `secret_ref`, `monitor_runs_total` + `alert_failures_total` via `count_monitor_runs`
  - Surfaced by: E2/E9 + A4/A9 — Files: `src/servicecore/alerts.py`, `src/servicecore/store.py` — Verify: retry/fail-closed/count tests
- [x] **T4 (P1, human ~2h / CC ~20min)** — scheduler auth — `X-Scheduler-Key` sibling dependency + startup env uniqueness checks
  - Surfaced by: D4 + A5 — Files: `src/servicecore/api.py`, `src/servicecore/auth.py` — Verify: 401/200/collision tests
- [x] **T5 (P2, human ~3h / CC ~30min)** — retention+replay — `prune_audits` + `prune-audits --older-than` + `alert-replay <event_id>` + `get_event`
  - Surfaced by: E5/E9 — Files: `src/servicecore/store.py`, `src/servicecore/cli.py` — Verify: predicate + tombstone tests
- [x] **T6 (P2, human ~5h / CC ~1h)** — surfaces — `GET /monitors/{id}/runs`, Workbench webhook fields + runs panel + ETA + tombstone state
  - Surfaced by: E1/E4/E8 — Files: `src/servicecore/api.py`, `workbench/src/**` — Verify: endpoint tests + vitest
- [x] **T7 (P2, human ~2h / CC ~20min)** — SARIF CI — `.github/workflows/sarif-upload.yml` fixture→signed-audit→export→upload per A8
  - Surfaced by: SARIF gap + A8 — Files: `.github/workflows/`, `evals/` — Verify: workflow green on branch
- [x] **T8 (P3, human ~2h / CC ~30min)** — docs — API.md, CHANGELOG.md, OPERATIONS.md (deadline/concurrency, FUSE/WAL, durable-DB, ops-provisioned orgs), THREAT_MODEL.md, README.md
  - Surfaced by: docs task + A5 — Files: `docs/**`, `README.md` — Verify: links + ops walkthrough

## Eng Review (2026-11-30, plan-eng-review; outside voice: claude-code unavailable — OAuth expired)

### Decision Ledger
- **D1 (structure):** Original arrangement — run engine stays in alerts.py, records in store.py, wiring in api.py. ~10 code files + 6 test files + 5 docs. No new module.
- **D2 (regression):** Dedicated regression test approved — `POST /monitors/{id}/run` contract pinned by extending `tests/test_api.py` existing block (lines ~796-805 already assert `baseline_audit_id` + `last_run_at_utc`).
- Scope Challenge A: complexity gate tripped (new services: monitor_runs store surface, execute_monitor_run, scheduler-key dep) → structure question mandatory; answered D1.

### Section Findings (all informational, none blocking)
1. **Architecture:** `execute_monitor_run` boundary design-twice — shape A (inside alerts.py, chosen) vs shape B (dedicated `monitor_runs.py`, rejected: would be 4th monitor-logic home). Red-flag screen clean; "two ways to do one task" resolved by shared executor. `[INFORMATIONAL] (7/10)` — A2 `max_runs` bound needs `truncated`/`remaining_due` in run-due response or operators can't see backlog → folded into A3 contract as amendment A10.
2. **Code Quality:** `[INFORMATIONAL] (8/10)` prune deletion must reuse `delete_audit` cascade (store.py:277-280), not a second delete path — in plan wording; verify at impl. `[INFORMATIONAL] (7/10)` cli.py `[r.audit.audit_id for r in results]` TypeErrors on NULL audit — resolved by A3 outcome printing.
3. **Tests:** pytest + node:test (workbench `npm test` = tsc + node --test). All 12 new codepaths have named tests in T1–T8. D2 extends existing block. Test plan artifact: `~/.gstack/projects/creova-gif-servicecore/justinmafie-main-eng-review-test-plan-20261130-164626.md`.
4. **Performance:** index on monitor_runs + max_runs bound + indexed COUNT — 0 new issues.

### Outside Voice
Attempted claude-code (plan-review role, 300s bound): **unavailable** — OAuth session expired, exit 1. No native fallback per skill routing. Prior codex attempt also unavailable (MODEL_UNUSABLE). Both providers now down — flag for user: re-auth `claude` CLI or set `plan_review_tier smart` for future reviews.

### Amendment A10 (added this review)
`run_due_monitors` response gains `truncated: bool` + `remaining_due: int` when `max_runs` bound hit — operators can see scheduler backlog instead of silently dropping due monitors.

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
|--------|---------|-----|------|--------|----------|
| CEO Review | `/plan-ceo-review` | Scope & strategy | 1 | CLEAR | 8 proposals, 7 accepted, 0 deferred |
| Outside Review | codex CLI + claude-code (auto) | Independent 2nd opinion | 2 | unavailable | codex MODEL_UNUSABLE; claude-code OAuth expired — no completed external review |
| Eng Review | `/plan-eng-review` | Architecture & tests (required) | 1 | issues_open | 4 informational findings; all amended/resolved in-place (A10 added); 0 blocking |
| Design Review | `/plan-design-review` | UI/UX gaps | 0 | — | optional — modest UI scope |
| DX Review | `/plan-devex-review` | Developer experience gaps | 0 | — | not applicable |

- **OUTSIDE COVERAGE:** none — codex (`gpt-6.2-astra` MODEL_UNUSABLE) and claude-code (OAuth expired) both unavailable this session. CEO-review outside fallback did produce verified findings → amendments A1–A9. Eng review proceeded with self-review only; recommend re-running outside voice after re-auth.
- **VERDICT:** CEO + ENG CLEARED — Wave 19 plan is implementation-ready (D1/D2 locked, A1–A10 amendments in scope). Outside-review gap noted, not blocking.
NO UNRESOLVED DECISIONS
