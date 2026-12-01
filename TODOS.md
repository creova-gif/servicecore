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
