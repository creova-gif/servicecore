# TODOS — servicecore

Deferred work surfaced by reviews. Each entry records its decision ID and why it was deferred.

## T1 — Monitor run-claim fencing (P2, from D7, CEO review 2026-11-30)
- **What:** Only one `execute_monitor_run` per monitor at a time — a claim row/lease written before the run, or a DB-level guard.
- **Why:** Cloud Scheduler retries non-2xx (and a manual run can overlap the due loop); a double-run burns a crawl, writes a duplicate audit, double-alerts, and races `baseline_audit_id`. Under the 300s Cloud Run request timeout this is the *expected* failure path, not an edge case.
- **Pros:** eliminates duplicate audits/alerts; makes scheduler retries safe.
- **Cons:** new claim lifecycle (expiry/orphaned claims); Wave 19's `monitor_runs` row-insert-at-start (A7) gives a natural claim record.
- **Context:** `run_due_monitors` (alerts.py) sets `last_run_at_utc` post-scan; `monitor_runs` rows gain a pending/running state under A7. Lands naturally with the async-execution phase (jobs out of the request path).
- **Effort:** human S–M / CC S. **Depends on:** Wave 19 `monitor_runs` (T1/T2).

## T2 — `monitor_run.failed` org-webhook notification (P2, from D8, CEO review 2026-11-30)
- **What:** Emit a `monitor_run.failed` signed event to the monitor's configured `webhook_url` when a run fails — reuses the Wave 19 dispatch/retry/event path.
- **Why:** A monitor whose target goes dark writes `run_outcome='failed'` rows forever but the org is never told — the channel this wave builds stays silent exactly when it matters.
- **Pros:** closes the failure-visibility loop for customers, not just operators.
- **Cons:** new event type + receiver-side handling; alert fatigue if cadence is tight (consider dedup/throttle).
- **Context:** `dispatch_webhook_alert` gains `alert.failed`/`alert.delivered` audit events in Wave 19; this adds a third event kind through the same path.
- **Effort:** human M / CC S–M. **Depends on:** Wave 19 E1/E2 (per-monitor webhook config + dispatch contract).

## T3 — `alert-replay` should resolve the monitor's `webhook_secret_ref` (P3, pre-landing review 2026-12-01)
- **What:** `servicecore alert-replay` signs replays with `--webhook-secret`/`SERVICECORE_WEBHOOK_SECRET` only; events originally dispatched under `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>` are re-signed with the wrong key (receiver rejects) or misattributed in the recorded `alert.delivered` event.
- **Why:** Replay is an operator tool; a wrong-key replay fails loudly at the receiver rather than silently, so impact is forensic confusion, not delivery fraud.
- **Pros:** replay produces a signature the receiver accepts; recorded `signed`/`delivered` fields stay truthful.
- **Cons:** needs a monitor lookup (event → audit → monitor) or storing the resolved env name in the original event detail.
- **Context:** `src/servicecore/cli.py` alert-replay handler; `_resolve_webhook_secret` in `src/servicecore/alerts.py`.
- **Effort:** human S / CC S.

## T4 — Duplicate `monitor_runs` row on mid-flight store failure (P3, pre-landing review 2026-12-01)
- **What:** `execute_monitor_run` persists a placeholder `failed` row up-front; if a later store call (`save`/`save_monitor`/`_record_alert_event`) throws, the isolation belt writes a second failed `MonitorRunRecord` — two rows for one logical run, double-counted failure metrics.
- **Why:** Edge case (requires a store failure mid-run); run history can show phantom failures and mask a delivered alert.
- **Pros:** single row per logical run; accurate `servicecore_monitor_runs_total`.
- **Cons:** needs run-id propagation or upsert-by-run-id semantics.
- **Context:** `src/servicecore/alerts.py` `execute_monitor_run` (~L270 placeholder, ~L466 belt).
- **Effort:** human S / CC S.

## T7 — Post-run exceptions can escape the failure path (P3, adversarial review 2026-12-01)
- **What:** In `execute_monitor_run`, exceptions raised after `run_audit` returns (bundle `save`, `diff_bundles`, monitor merge, alert dispatch bookkeeping) are not caught by the audit try/except — they propagate to the `run_due_monitors` isolation belt, which writes a *second* failed `monitor_runs` row for a run whose audit bundle was already persisted, and a delivered alert may lack its `alert.delivered`/`alert.failed` event.
- **Why:** Edge case, but produces phantom failure rows and forensic gaps; overlaps T4 (duplicate run rows).
- **Pros:** wrap the post-scan section so post-run failures update the existing run row instead of adding a new one.
- **Cons:** needs care not to mask real errors.
- **Context:** `src/servicecore/alerts.py` `execute_monitor_run` (~L296-420); belt at `run_due_monitors` (~L484).
- **Effort:** human S / CC S.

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
- **What (additional, adversarial re-review 2026-12-01):** (g) `_persist_monitor_run_state` get+save is still non-atomic — a PATCH landing between fetch and save is reverted (needs store CAS/version or wider lock; related to T1 run fencing); (h) `DELETE /audits` cascade-deletes `audit_events`, destroying the compliance/alert-replay trail — decide whether events should outlive bundles; (i) `DELETE /audits` baseline check pages an `updated_at_utc`-ordered list — concurrent monitor writes can shift rows mid-pagination (TOCTOU, self-heals next run); (j) `mark_monitor_runs_pruned` sets the `pruned` column but not `run_json`, and `save_monitor_run` upsert can resurrect `pruned=0` from a stale record; (k) `_verify_stripe_signature` has no timestamp tolerance — captured webhook payloads replay indefinitely where event dedup is absent; (l) `list_due_monitors`/`list_monitors_for_org` pagination races concurrent `save_monitor` writes (bounded: a monitor runs one cadence late); (m) failed runs consume the cadence slot via `last_run_at_utc` — no `last_attempt` vs `last_success` distinction for silence alerting.
- **Effort:** human S each / CC XS–S.
