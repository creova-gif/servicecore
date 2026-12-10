# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Admin token API (onboarding/offboarding):** `POST /admin/tokens` mints revocable org bearer tokens (jti claim, configurable TTL, default 90d), `GET /admin/tokens` lists issued-token metadata, `DELETE /admin/tokens/{jti}` revokes. Guarded by `SERVICECORE_ADMIN_KEY` / `X-ServiceCore-Admin-Key` (503 when unconfigured). Revocation enforced in `get_current_tenant` against a new `api_tokens` store table (both backends); token strings are never persisted. CLI: `servicecore token mint|list|revoke`.
- **Service Operational Intelligence (Waves 20+):**
  - Read layer: `GET /monitors/{monitor_id}/health`, `GET /knowledge/rules`, `GET /ops/metrics?days=N`, and `GET /incidents` (derived regression episodes from monitor run records).
  - Workbench Ops panel: metrics window selector, audit-operations and monitor-reliability cards, incident history table, and per-rule service knowledge; per-monitor health drill-down in the run-history expansion.
  - `monitor_run.failed` webhook notifications: failed monitor runs now dispatch a signed `MonitorRunFailedPayload` to the monitor's configured webhook (same retry/signing/fail-closed secret-ref path as regression alerts); replayable via `servicecore alert-replay`.
  - Monitor run-claim fencing (T1): `execute_monitor_run` claims exclusive per-monitor run rights before scanning — atomic `monitor_run_claims` upsert in SQLite, locked dict in memory, 600s TTL for orphan recovery, token-checked release. Concurrent scheduler retries, duplicate deliveries, or manual/scheduled overlap now skip with `monitor run already in progress` instead of double-scanning, double-alerting, or racing `baseline_audit_id`.
  - Monitor-run retention (T8): `servicecore prune-monitor-runs --older-than` hard-deletes run-history rows per org; outcome counters moved to a cumulative `monitor_run_totals` table so `servicecore_monitor_runs_total`/`servicecore_monitor_alert_failures_total` stay monotonic across prunes and are no longer recomputed by scanning `monitor_runs` on every `/metrics/prometheus` scrape.
  - Hardening batch (T9): `GET /audits/{id}/events` serves synthetic `monitor:{id}` event trails; Stripe webhook signatures enforce a ±300s timestamp tolerance; scheduler-key `run-due` calls get a dedicated rate-limit bucket; `AuditStore.update_monitor` makes monitor run-state merges atomic; `InMemoryAuditStore` list ordering now matches SQLite; `--older-than` rejects oversized durations cleanly; Workbench invalidates cached run history after run-due sweeps.
  - Playbooks v1 (ADR-002): rule-keyed remediation playbooks — builtin library (8 HTML + 6 PDF rules) plus org-authored overrides; CRUD endpoints; `POST /audits/{id}/findings/{fid}/playbook` records applied outcomes; `PlaybookOutcome` status (`applied` → `verified_fixed`/`recurred`) derived from monitor run diffs, never self-reported; `GET /playbooks/{id}/outcomes` reports per-playbook holds rate.
  - Playbook outcomes surface: `GET /playbook-outcomes` org-scoped list with `playbook_id`/`monitor_id`/`status` filters, `POST /playbook-outcomes/{id}/dismiss` terminal dismissal (`409` on already-terminal), and a Playbooks section in the Workbench Ops panel (effective set, per-playbook outcome badges, holds rate, expandable step lists).
  - Org digest reports: `GET /digest` (structured executive summary — audit ops, monitor reliability, incidents, top rules, playbook outcome stats) and `GET /digest/markdown` (branded markdown with scope/method, limitations, version stamp, disclaimer). Shared aggregations extracted to `servicecore/ops.py` so `/ops/metrics`, `/knowledge/rules`, `/incidents`, and `/digest` report identical numbers.
  - Policy verification v1 (ADR-003): org-scoped versioned `Policy` packs (`policies` + `policy_evaluations` tables, both store backends) evaluated deterministically over immutable `FindingEvidence` at audit ingest and monitor runs; per-clause severity-ceiling verdicts (`pass`/`warn`/`fail`), `policy_version`-pinned append-only evaluations, re-evaluation on `rules`/`enabled` edits, single-default-policy enforcement, and CRUD + evaluation-history endpoints. `blocks_export` is schema-reserved but not enforced in v1. Workbench surfaces: Policies section in the Ops panel and a Policy Verdicts disclosure per audit.
  - Dependency intelligence v1 (ADR-004): per-audit `CrawlGraph` persistence (`audit_graphs` table, both store backends) — discovered page/PDF nodes and html/pdf link edges recorded by `SiteCrawlScanner`, single-node fallback for other scanner backends; `GET /audits/{id}/graph`, `GET /audits/{id}/impact` (per-rule findings/components/pages/worst-severity), and `GET /knowledge/components` (cross-audit component-fingerprint registry over the 500 most recent org audits). Workbench surfaces: Component Registry section in the Ops panel and a Crawl Graph & Rule Impact disclosure per audit.
  - Defensibility report export (Phase 4): `GET /defensibility` + `GET /defensibility/markdown` compose knowledge depth (audits/rules/components, signed-evidence counts), operational reliability, policy-verification totals + verdict distribution, playbook outcome stats, integration coverage, and a golden-set benchmark scorecard. The SMB benchmark moved into the package (`servicecore/benchmark.py`; `evals/` remains as CI-compatible shims) and runs once per process with `ClaudeSynthesizer(deterministic_only=True)` — no LLM calls on the request path. Shared additions: `OpsSnapshot.signed_audits`, `ops.compute_component_registry` (the `/knowledge/components` aggregation is now shared with the report).
  - Component-registry persistence: `component_registry` store table (both backends) accumulates per-(org, fingerprint) `rule_ids`/`audit_ids`/`pages`/`last_seen_at_utc` at audit ingest (`POST /audits` and monitor-run paths) instead of being recomputed per request over a 500-audit window. `GET /knowledge/components` reads persisted rows and backfills from the 2000 most recent audits on first read for pre-upgrade orgs; `rule_id`-filtered queries still compute over the 500-audit window (persisted rows can't attribute audits to a specific rule). Deleting an audit (endpoint or `prune-audits`) removes its id from contributing rows; `pages` stays cumulative.
- **Wave 19 — Monitor Autonomy, Alert Durability & Retention:**
  - Autonomous monitor execution: `POST /monitors/run-due` now runs due monitors end-to-end with per-monitor failure isolation, a `max_runs` bound, and `truncated`/`remaining_due` backlog markers in the `DueMonitorsResult` response.
  - Scheduler auth: `X-Scheduler-Key` header authenticated against `SERVICECORE_SCHEDULER_KEY_<ORG_ID>` env vars (checked only when no `Authorization` header is present) for Cloud Scheduler/cron triggers.
  - Per-monitor alert config: `webhook_url` + `webhook_secret_ref` (`^[A-Z0-9_]+$`) on `MonitorSchedule`, create/PATCH requests (tri-state webhook PATCH), and Workbench create-form fields; secret resolution `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>` (org-namespaced) → per-call secret → `SERVICECORE_WEBHOOK_SECRET` → unsigned, fail-closed on unresolvable refs.
  - Alert durability: bounded retry (≤3 attempts, exponential backoff) inside `dispatch_webhook_alert`; `alert.delivered`/`alert.failed`/`monitor.run_failed` audit events under `system:monitor-scheduler`; `servicecore_monitor_runs_total{outcome}` and `servicecore_monitor_alert_failures_total` Prometheus counters derived from durable run records.
  - Monitor run persistence: `monitor_runs` table + `GET /monitors/{monitor_id}/runs` (limit/offset), shared `execute_monitor_run` for manual and scheduled paths, Workbench run-history panel with `pruned` tombstones and next-run ETA.
  - Audit retention: `prune_audits` store operation + `servicecore prune-audits --older-than` CLI deleting only unsigned, unreferenced, expired audits with event cascade and `monitor_runs.pruned` tombstones; `servicecore alert-replay <event_id>` CLI + `AuditStore.get_event_by_id` for webhook replay.
  - SARIF CI: `.github/workflows/sarif-upload.yml` materializes an evals-corpus PDF fixture, produces a signed audit, exports SARIF 2.1.0, and uploads to GitHub Code Scanning.

## [0.1.0] - 2026-11-26

### Added

- **Wave 1 — Core Compliance Engine & Evals:**
  - Pydantic v2 domain schemas (`src/servicecore/schemas.py`) for evidence, patches, reviews, telemetry, and bundle diffs.
  - Deterministic Playwright/axe-core web scanner and `pypdf` PDF/UA inspector (`src/servicecore/scanners.py`) with SSRF protection.
  - Evidence-bound Claude remediation synthesizer with deterministic template fallback and XSS sanitization (`src/servicecore/synthesizer.py`).
  - SHA-256 canonical evidence signing, verification, bundle diffing, HTML/WeasyPrint PDF report rendering, and GitHub issue markdown export (`src/servicecore/exporter.py`).
  - CLI entrypoint (`src/servicecore/cli.py`) and 5-fixture SMB benchmark evaluation suite (`evals/corpus.py`, `evals/runner.py`).
- **Wave 2 — Architecture, API, Workbench & Deployment:**
  - Architecture Decision Record (`docs/adr/001-dual-engine-evidence-architecture.md`) and design system specification (`DESIGN.md`).
  - FastAPI service (`src/servicecore/api.py`) with bearer token auth, audit execution, review sign-off, and verification endpoints.
  - Next.js Reviewer Workbench (`workbench/`) for inspecting findings, approving/editing patches, and viewing evidence digests.
  - Container and CI/CD packaging (`Dockerfile`, `docker-compose.yml`, `cloudrun.yaml`, `.github/workflows/ci.yml`).
- **Wave 3 — Persistence, Live Workbench, Certified PDF & Partner Packaging:**
  - SQLite persistence store (`SQLiteAuditStore`) alongside live Workbench API integration.
  - Certified PDF export endpoint with unsigned-bundle gating.
  - Offline design-partner demo script (`scripts/demo_partner_audit.py`), deterministic test coverage (`tests/test_demo_partner.py`), `LICENSE`, and `CHANGELOG.md`.
- **Wave 4 — Multi-Page Crawl, Regression Diff & GitHub Publisher:**
  - Same-origin bounded BFS web/PDF crawler (`src/servicecore/crawler.py`).
  - Regression diff API (`GET /audits/{audit_id}/diff?baseline_id=...`) and Workbench regression comparison UI (`+N new`, `-N resolved`, `N persisting`, `N reopened`).
  - GitHub issue publisher (`src/servicecore/github_publisher.py`) for exporting approved/edited findings to repository issues.
- **Wave 5 — Crawl Integration, Monitor Persistence & Workbench GitHub Publish UI:**
  - CLI and `POST /audits` integration for `crawl`, `max_pages`, and `max_pdfs` options.
  - `MonitorSchedule` persistence and `/monitors` API endpoints (`GET`, `POST`, `POST /monitors/{id}/run`).
  - Workbench inline GitHub issue publishing workflow with ephemeral token handling and created issue links.
- **Wave 6 — CLI Verify/Diff, SARIF 2.1.0 Export & Monitors UI:**
  - Exposed `servicecore verify` and `servicecore diff` CLI subcommands for offline SHA-256 verification and baseline diffing.
  - Added SARIF `2.1.0` exporter (`src/servicecore/sarif.py`) and `GET /audits/{audit_id}/export/sarif` endpoint.
  - Added Workbench Recurring Monitors UI panel with schedule creation and `"Run Now"` baseline diff integration.
- **Wave 7 — Due-Monitor Scheduler, Webhook Alerts, CLI SARIF & CI Templates:**
  - Added due-monitor background scheduler loop and SSRF-safe signed webhook regression alerts (`src/servicecore/alerts.py`).
  - Added `servicecore sarif` CLI subcommand for exporting signed `AuditBundle` files to SARIF `2.1.0`.
  - Added Workbench SARIF download action and repository CI/contribution templates (`.github/workflows/ci.yml`, `CONTRIBUTING.md`).
- **Wave 8–9 — Enterprise Hardening, Pagination, Metrics & Modularity:**
  - Enabled SQLite WAL mode with busy timeout and foreign-key enforcement for concurrent persistence safety.
  - Added token `exp` TTL validation, security response headers, `X-Request-ID` propagation, structured JSON logging, and sliding-window rate limiting.
  - Added `/readyz` readiness and `/metrics` observability probes alongside paginated `/audits` and `/monitors` list endpoints.
  - Hardened the multi-page crawler with URL canonicalization and crawl budget guards.
  - Switched Workbench typography to offline-safe system font stacks and decomposed the UI into modular `HeaderBar`, `QueuePanel`, `MonitorsPanel`, and `DecisionCanvas` components.
  - Added `container-build-validation` CI job validating `docker compose config --quiet` and building both `servicecore-api:ci` and `servicecore-workbench:ci` images.
- **Wave 10 — Monitor Lifecycle CRUD, Formula-Safe CSV Export & Keyboard Hook Extraction:**
  - Added `PATCH /monitors/{monitor_id}` and `DELETE /monitors/{monitor_id}` endpoints with org-scoped persistence and Workbench monitor lifecycle controls.
  - Added formula-safe CSV export (`GET /audits/{audit_id}/export/csv`) and Workbench `"Download Bundle JSON"` / `"Download CSV"` export actions.
  - Extracted Workbench keyboard triage shortcuts into a dedicated hook with expanded unit test coverage.
- **Wave 11 — Outbound Webhook HMAC Signing, Audit Deletion & Concurrent SQLite Stress Verification:**
  - Added outbound webhook HMAC-SHA256 signing for monitor alert deliveries.
  - Added `DELETE /audits/{audit_id}` endpoint with org-scoped persistence, Workbench `"Delete"` audit switcher control, and `deleteAudit` API client coverage.
  - Added concurrent SQLite WAL stress verification tests for multi-writer audit and monitor operations.
- **Wave 12 — Monitor SSRF-on-Write, 1 MiB Body-Size DoS Guard, CLI `monitors-run-due` & Inline Delete Confirmation:**
  - Added SSRF target validation on monitor creation to reject private/loopback/metadata URLs on write.
  - Enforced a 1 MiB request body-size DoS guard in the API service.
  - Added `monitors-run-due` CLI subcommand for executing due monitors and dispatching webhook alerts.
  - Added two-click inline delete confirmation for selected audits in `HeaderBar` and recurring monitors in `MonitorsPanel`.
- **Wave 13 — Executive Audit Summary Endpoint, Webhook Signature Verifier, Queue Search & Shortcuts Help:**
  - Added `GET /audits/{audit_id}/summary` returning lightweight executive counts without full findings payloads.
  - Added `verify_webhook_signature` helper (`src/servicecore/alerts.py`) for validating `X-ServiceCore-Signature-256` and `X-ServiceCore-Event` webhook deliveries.
  - Added Workbench Queue search filtering and `?` keyboard shortcuts help dialog.
- **Wave 14 — Bulk Evidence-Bound Triage, Thread-Safe InMemory Store & Shortcuts Dialog Focus Restoration:**
  - Added `POST /audits/{audit_id}/findings/bulk-review` for evidence-bound bulk finding approval.
  - Added thread-safe locking to `InMemoryAuditStore` for concurrent access.
  - Added `"Approve All Bound"` bulk triage action and keyboard shortcuts dialog focus restoration in the Workbench.
- **Wave 15–16 — Chain-of-Custody Audit Events & Enterprise API Reference:**
  - Added immutable compliance audit event logging (`GET /audits/{audit_id}/events`) covering finding reviews, bulk reviews, certified exports, and GitHub issue publishing.
  - Published enterprise API reference documentation in `docs/API.md` covering bearer authentication, all grouped endpoints, webhook signature verification, and standard error codes.
  - Documented `SERVICECORE_RATE_LIMIT_PER_MINUTE` and `SERVICECORE_ENABLE_DOCS` in `.env.example` and `README.md`.
- **Wave 17 — Prometheus Metrics, Replay-Safe Webhook Verification & Workbench Triage Unit Suite:**
  - Added `GET /metrics/prometheus` (`text/plain; version=0.0.4; charset=utf-8`) exposing `servicecore_audits_total`, `servicecore_monitors_total`, `servicecore_stripe_events_total`, and `servicecore_uptime_seconds`.
  - Added `X-ServiceCore-Timestamp` replay-window protection (`max_age_seconds=300`) and timestamped `<timestamp>.<raw_body>` HMAC-SHA256 signing/verification in `src/servicecore/alerts.py`.
  - Extracted Workbench triage utilities (`workbench/src/lib/triage.ts`) with unit test coverage.
- **Wave 18 — Online SQLite Backup/Integrity Verification & Operations Runbook:**
  - Added `SQLiteAuditStore.backup` and `servicecore backup --db-path ... --out ...` online SQLite WAL backup with `PRAGMA integrity_check` verification.
  - Published `docs/OPERATIONS.md` covering probes and structured JSON logging, online SQLite WAL backup/DR and `monitors-run-due` scheduling, secret rotation, and incident response (`429 Retry-After`, `SSRFBlockedError`, `EvidenceMismatchError`, `GET /audits/{audit_id}/events`), and linked it in `README.md`.
