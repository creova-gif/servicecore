# TODOS — servicecore

Deferred work surfaced by reviews. Each entry records its decision ID and why it was deferred.

## T1 — ~~Monitor run-claim fencing~~ DONE (2026-12-03)
- **Resolved:** `execute_monitor_run` is now a claim wrapper around the run body. `AuditStore.try_claim_monitor_run`/`release_monitor_run_claim` provide atomic per-`(org_id, monitor_id)` claims: SQLite uses a single-statement `INSERT ... ON CONFLICT ... WHERE expires_at_utc <= now` upsert on a new `monitor_run_claims` table; `InMemoryAuditStore` uses a locked dict. Claims carry a 600s TTL so orphaned claims from killed runs self-heal, and release is token-checked so a stale owner cannot free a newer claim. A contended run returns `MonitorRunResult(error="monitor run already in progress")` with no scan, audit, baseline write, or alert — covering scheduler retries, duplicate Cloud Scheduler deliveries, and manual/scheduled overlap.

## T2 — ~~`monitor_run.failed` org-webhook notification~~ DONE (2026-12-03)
- **Resolved:** `execute_monitor_run` now dispatches a signed `monitor_run.failed` event (`MonitorRunFailedPayload`) to the monitor's effective webhook URL on any run failure — scan errors and post-scan errors alike — reusing the regression dispatch/retry/signing path and per-monitor `webhook_secret_ref` fail-closed resolution. Delivery outcomes persist as `alert.delivered`/`alert.failed` events keyed to `audit_id="monitor:{monitor_id}"` with `detail.event="monitor_run.failed"`; `alert-replay` reads `detail.event` and replays both payload types. Cadence bounds notification frequency (one alert per scheduled run); executor-belt failures in `run_due_monitors` are not notified (the executor itself is the failure).

## T3 — ~~`alert-replay` should resolve the monitor's `webhook_secret_ref`~~ DONE (2026-12-01)
- **Resolved:** `alert.*` event detail now records `webhook_secret_ref`, and `alert-replay` resolves `SERVICECORE_WEBHOOK_SECRET_<ORGHEX>_<REF>` (falling back to `SERVICECORE_WEBHOOK_SECRET`). The `--webhook-secret` argv flag was also removed from both `alert-replay` and `monitors-run-due` — secrets are env-only, never on the command line (process list / shell history exposure).

## T4 — ~~Duplicate `monitor_runs` row on mid-flight store failure~~ DONE (2026-12-01)
- **Resolved:** post-scan work in `execute_monitor_run` now runs inside a second try/except that routes every failure through `_record_run_failure` — the same run row is updated to `failed`, `last_run_at_utc` advances, and `monitor.run_failed` is recorded. The isolation belt only fires for bugs inside the executor itself.

## T7 — ~~Post-run exceptions can escape the failure path~~ DONE (2026-12-01)
- **Resolved:** same fix as T4 — the post-`run_audit` section is wrapped so bundle save, diff, monitor merge, and alert bookkeeping failures all update the existing run row instead of escaping to the belt. Additionally `run_due_monitors` gained `time_budget_seconds` (default 240s) so a sweep stops *starting* new monitors before the Cloud Run request deadline; remaining work is reported via `truncated`/`remaining_due`.
- **Residual:** an in-flight monitor cannot be preempted — a single monitor whose scan+alert exceeds the platform timeout can still lose its row update (the belt now records a failed row, but `last_run_at_utc` stays stale → retried next sweep, which is the desired recovery). True run fencing remains T1.

## T8 — `monitor_runs` has no retention bound (P3, adversarial review 2026-12-01)
- **What:** `monitor_runs` grows unboundedly — failed rows are never tombstoned, `count_monitor_runs` scans per dashboard scrape, and there is no prune path analogous to `prune_audits`.
- **Why:** Long-lived deployments accumulate run history indefinitely; Workbench run-history queries degrade.
- **Pros:** age/count-based prune (respecting `pruned` tombstones) keeps the table bounded.
- **Cons:** retention policy decision (how long to keep run rows vs audit bundles).
- **Context:** `src/servicecore/store.py` `save_monitor_run`/`list_monitor_runs`; `prune_audits` is the model.
- **Effort:** human S / CC S.

## T9 — Minor hardening notes from adversarial review (P4, 2026-12-01)
- **What:** Consolidated low-severity items: (a) `monitor:{id}` synthetic `audit_id` events (`monitor.run_failed`, `alert.*`) are unreachable via `GET /audits/{id}/events`; (b) `servicecore audit-prune --older-than` huge durations raise uncaught `OverflowError`; (c) Workbench monitor run-history cache never refreshes on expand/run-due; (d) `InMemoryAuditStore` vs `SQLiteAuditStore` list ordering/pagination semantics drift; (e) scheduler `run-due` sweeps share the tenant API rate-limit bucket — a busy org can 429 its own scheduler; (f) webhook SSRF DNS-rebinding TOCTOU persists (validated hostname can re-resolve to a private IP at connect time) — wider blast radius now that stored monitor webhooks fire on cadence.
- **Why:** Each is low-impact; (f) is the only security-relevant one and is inherent to hostname-based SSRF checks without IP pinning.
- **What (additional, adversarial re-review 2026-12-01):** (g) `_persist_monitor_run_state` get+save is still non-atomic — a PATCH landing between fetch and save is reverted (needs store CAS/version or wider lock; related to T1 run fencing); (h) `DELETE /audits` cascade-deletes `audit_events`, destroying the compliance/alert-replay trail — decide whether events should outlive bundles; (i) `DELETE /audits` baseline check pages an `updated_at_utc`-ordered list — concurrent monitor writes can shift rows mid-pagination (TOCTOU, self-heals next run); (j) ~~`save_monitor_run` upsert can resurrect `pruned=0`~~ DONE (2026-12-01 — `pruned` is now sticky in both the SQLite upsert and the in-memory store); (k) `_verify_stripe_signature` has no timestamp tolerance — captured webhook payloads replay indefinitely where event dedup is absent; (l) `list_due_monitors`/`list_monitors_for_org` pagination races concurrent `save_monitor` writes (bounded: a monitor runs one cadence late); (m) failed runs consume the cadence slot via `last_run_at_utc` — no `last_attempt` vs `last_success` distinction for silence alerting.
- **What (resolved 2026-12-01, adversarial pass-2 fix batch):** webhook dispatch now streams via `client.stream` (no buffered response bodies) with `trust_env=False` on the managed client; `validate_public_url` rejects URLs containing userinfo credentials; `POST /monitors` is rate-limited; CLI handlers catch `sqlite3.Error`/`httpx.HTTPError`; secrets no longer accepted on argv (see T3).
- **Effort:** human S each / CC XS–S.

## T10 — Service Operational Intelligence expansion (direction brief 2026-12-03)
- **What:** Phased expansion toward service knowledge layer, dependency intelligence, operational workflows, policy verification, health analysis, incident history, playbooks, enterprise integrations, eval framework, and ops metrics — per `docs/plans/2026-12-03-service-operational-intelligence.md`.
- **Why:** Customer-direction brief; audit-first, evidence-gated ("no expansion without customer evidence").
- **Context:** Plan doc contains the implemented-scope audit, gap map, 4-phase roadmap, and metrics framework. Phase 1 (knowledge/health read layer over existing `audit_events`/`monitor_runs`/`DiffReport` data) is the cheapest first increment. Guardrail: each phase ships as its own PR series; unrelated service-management features are out of scope absent customer evidence.
- **Effort:** human L overall / CC M per phase.
