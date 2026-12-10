# ServiceCore Compliance API Reference

Base URL (local development): `http://localhost:8000`  
OpenAPI / Swagger UI (when enabled): `/docs` and `/redoc` (controlled by `SERVICECORE_ENABLE_DOCS`)

All non-`GET`/`HEAD`/`OPTIONS` requests enforce a **1 MiB** (`1,048,576` bytes) request body limit, and every response includes security headers (`X-Request-ID`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`). Tenant-scoped routes (`/audits`, `/monitors`, `/dev/token`) also set `Cache-Control: no-store`.

---

## Authentication

Tenant-scoped endpoints require an HMAC-SHA256 signed bearer token in the `Authorization` header:

```http
Authorization: Bearer <token>
```

### Token Format & Claims

Tokens use a compact two-segment format: `<base64url_payload>.<base64url_hmac_sha256_signature>`, signed with `SERVICECORE_AUTH_SECRET`.

| Claim | Type | Required | Description |
| --- | --- | --- | --- |
| `org_id` | `string` | Yes | Tenant organization identifier; all audits, monitors, and events are strictly scoped to this `org_id`. |
| `sub` | `string` | Yes | Reviewer or actor subject identifier (recorded as `reviewer_id` and `actor_sub` in audit events). |
| `iat` | `integer` | No | Issued-at Unix timestamp (seconds). Set automatically by `mint_auth_token`. |
| `exp` | `integer` | No | Expiration Unix timestamp (seconds). Default TTL in `mint_auth_token` is `86400` seconds (24 hours). |

### Local Development Token (`POST /dev/token`)

When `SERVICECORE_DEV_MODE=1`, you can mint a local development token without configuring `SERVICECORE_AUTH_SECRET`:

```bash
curl -s -X POST http://localhost:8000/dev/token
```

Response (`200 OK`):

```json
{
  "token": "<base64url_payload>.<base64url_sig>",
  "org_id": "org_dev"
}
```

> **Note:** `POST /dev/token` returns `404 Not Found` whenever `SERVICECORE_DEV_MODE` is not `1`.

### Scheduler Key (`X-Scheduler-Key`)

`POST /monitors/run-due` accepts an `X-Scheduler-Key: <key>` header as an alternative to bearer auth for unattended schedulers (Cloud Scheduler, cron, systemd timers):

```http
X-Scheduler-Key: <key>
```

The presented key is compared (constant-time) against `SERVICECORE_SCHEDULER_KEY_<ORG_ID>` environment variables; the env suffix is lowercased before matching, so provision org ids in lowercase (e.g. `SERVICECORE_SCHEDULER_KEY_ORG_PROD` resolves org `org_prod`). A match authenticates the request as that org. The header is consulted **only when no `Authorization` header is present**; bearer tokens always take precedence. Unknown or missing keys return `401 Unauthorized`. Provisioning is ops-side: one `SERVICECORE_SCHEDULER_KEY_<ORG_ID>` env var per org.

---

## Endpoints

### Operations

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | None | Liveness probe returning `{"status": "ok"}`. |
| `GET` | `/healthcheck` | None | Alias for `/healthz` returning `{"status": "ok"}`. |
| `GET` | `/readyz` | None | Readiness probe; verifies SQLite connectivity (`SELECT 1;`) when `SQLiteAuditStore` is active (returns `503` on failure). |
| `GET` | `/metrics` | None | Operational metrics snapshot (`total_audits`, `total_monitors`, `processed_stripe_events`, `uptime_seconds`). |
| `GET` | `/metrics/prometheus` | None | Prometheus text-format (`text/plain; version=0.0.4; charset=utf-8`) scrape endpoint exposing `servicecore_audits_total`, `servicecore_monitors_total`, `servicecore_stripe_events_total`, `servicecore_uptime_seconds`, `servicecore_monitor_runs_total{outcome}`, and `servicecore_monitor_alert_failures_total`. |
| `POST` | `/dev/token` | None | Mints a dev bearer token for `org_dev` when `SERVICECORE_DEV_MODE=1` (otherwise `404`). |

### Admin & Onboarding

Operator-only endpoints for customer onboarding/offboarding. All require the `X-ServiceCore-Admin-Key` header matching `SERVICECORE_ADMIN_KEY` (or the `admin_key` passed to `create_app`). When unset, all three return `503`. The admin key is never a tenant credential — tenant bearer tokens cannot call these routes.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/admin/tokens` | Admin key | Mint a revocable org bearer token. Body: `org_id`, `sub`, `ttl_seconds` (`60..31622400`, default `7776000` = 90d). Returns `token` **once** plus `jti`, `org_id`, `sub`, `expires_at_utc`; only metadata is persisted (`api_tokens` table — the token string is never stored). |
| `GET` | `/admin/tokens` | Admin key | List issued-token metadata for `?org_id=` (`limit`/`offset` supported). Never returns token material. |
| `DELETE` | `/admin/tokens/{jti}` | Admin key | Revoke a token by `jti`; subsequent requests with it return `401 Token revoked`. `404` when unknown or already revoked. |

Tokens minted here carry a `jti` claim; revocation is enforced in `get_current_tenant` against the store, so it works across instances sharing the same `SERVICECORE_DB_PATH`. Tokens minted outside this API (e.g. `mint_auth_token` directly, `/dev/token`) have no `jti` and cannot be revoked — they remain valid until `exp`. CLI equivalent: `servicecore token mint|list|revoke --api-url ... --admin-key ...`.

### Audits & Chain of Custody

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/audits` | Bearer | List `AuditBundle` records for the authenticated `org_id`. Supports `limit` (`1..200`, default `50`) and `offset` (`>= 0`, default `0`). |
| `POST` | `/audits` | Bearer | Run a new web/PDF accessibility audit (`201 Created`). Body: `target_url` (must be an `http(s)` URL — local paths and other schemes rejected with `400`), `audit_price_usd` (`1500.0`), `crawl` (`false`), `max_pages` (`5`), `max_pdfs` (`5`). Rate-limited. |
| `GET` | `/audits/{audit_id}` | Bearer | Fetch a single `AuditBundle` scoped to the authenticated `org_id`. |
| `GET` | `/audits/{audit_id}/summary` | Bearer | Return lightweight `AuditSummary` executive counts (`total_findings`, review status counts, `critical_count`, `serious_count`, `signed`, `evidence_digest`, telemetry) without full findings payloads. |
| `DELETE` | `/audits/{audit_id}` | Bearer | Delete an audit scoped to the authenticated `org_id`, returning `{"deleted": true}`. Returns `409 Conflict` when the audit is referenced as a monitor's `baseline_audit_id`; monitor run rows pointing at the deleted audit are tombstoned (`pruned`). |
| `GET` | `/audits/{audit_id}/events` | Bearer | Return chronological immutable `AuditEvent` chain-of-custody entries (`finding.reviewed`, `finding.bulk_reviewed`, `audit.exported`, `audit.exported_pdf`, `audit.published_github`). Supports `limit` (`1..200`, default `50`) and `offset` (`>= 0`, default `0`). |
| `GET` | `/audits/{audit_id}/diff` | Bearer | Compare `audit_id` against query parameter `baseline_id` (`?baseline_id=...`), returning a `DiffReport` (`new_regressions`, `resolved`, `persisting`, `reopened`). |

### Triage

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `PATCH` | `/audits/{audit_id}/findings/{finding_id}` | Bearer | Review a single finding (`status`: `APPROVED`, `REJECTED`, or `EDITED`; optional `rejection_reason`, `edited_after_snippet`). Sanitizes HTML, validates patch binding, clears prior bundle signature, and records a `finding.reviewed` event. |
| `POST` | `/audits/{audit_id}/findings/bulk-review` | Bearer | Bulk approve or reject findings (`status`: `APPROVED` or `REJECTED`; optional `finding_ids` list, optional `rejection_reason`). Validates patch binding on all approved items, clears prior bundle signature, and records a `finding.bulk_reviewed` event. |

### Certified Exports & Publishing

All export and publish endpoints execute `sign_bundle` and `verify_bundle` first. Every non-rejected finding must be `APPROVED` or `EDITED` or the request fails with `409 Conflict`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/audits/{audit_id}/export` | Bearer | Sign, verify, and return `ExportResponse` (`audit_id`, `evidence_digest`, `html_report`, `github_issues_markdown`). Records `audit.exported`. |
| `POST` | `/audits/{audit_id}/export/pdf` | Bearer | Sign, verify, and render a Certified PDF (`application/pdf`) with `Content-Disposition` and `X-Evidence-Digest` headers. Records `audit.exported_pdf`. |
| `GET` | `/audits/{audit_id}/export/sarif` | Bearer | Sign, verify, and export findings as SARIF `2.1.0` JSON for GitHub Code Scanning / CI ingestion. |
| `GET` | `/audits/{audit_id}/export/csv` | Bearer | Sign, verify, and export findings as formula-safe CSV (`text/csv; charset=utf-8`) with `Content-Disposition` and `X-Evidence-Digest` headers. |
| `POST` | `/audits/{audit_id}/publish/github` | Bearer | Sign, verify, and publish approved/edited findings to GitHub Issues. Body: `repo` (`owner/repo`), `github_token`. Records `audit.published_github`. |

### Monitors

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/monitors` | Bearer | Create a recurring `MonitorSchedule` (`201 Created`). Body: `target_url` (SSRF-validated on write), `cadence_hours` (`1..720`, default `24`), `crawl`, `max_pages`, `max_pdfs`, optional `webhook_url` (SSRF-validated on write) and `webhook_secret_ref` (`^[A-Z0-9_]+$`, resolves `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>`). |
| `GET` | `/monitors` | Bearer | List `MonitorSchedule` records for the authenticated `org_id`. Supports `limit` (`1..200`, default `50`) and `offset` (`>= 0`, default `0`). |
| `PATCH` | `/monitors/{monitor_id}` | Bearer | Update a monitor's `enabled`, `cadence_hours`, `crawl`, `webhook_url`, or `webhook_secret_ref`. Webhook fields are tri-state: absent = keep, `null` = clear, value = set (`webhook_url` values are SSRF-validated). |
| `DELETE` | `/monitors/{monitor_id}` | Bearer | Delete a monitor scoped to the authenticated `org_id`, returning `{"deleted": true}`. |
| `GET` | `/monitors/{monitor_id}/runs` | Bearer | List persisted `MonitorRunRecord` rows for a monitor, newest first (`run_outcome`, `audit_id`, `alert_outcome`, `pruned` tombstone, `error_detail`, `new_regressions_count`, `fixed_count`). Supports `limit` (`1..200`, default `50`) and `offset` (`>= 0`, default `0`). |
| `GET` | `/monitors/{monitor_id}/health` | Bearer | Aggregated reliability telemetry for one monitor (latest 200 runs): `total_runs`, `successful_runs`, `failed_runs`, `success_rate`, `total_new_regressions`, `total_fixed`, `last_run_at_utc`, `last_outcome`, and `recent_runs` (latest 20). |
| `GET` | `/knowledge/rules` | Bearer | Org-scoped rule knowledge layer aggregated across audit history (up to 2,000 audits, `capped` flag when truncated): per `(rule_id, severity)` → `total_findings`, `audits_affected`, `by_review_status`, `last_seen_at_utc`. |
| `GET` | `/ops/metrics` | Bearer | Org-scoped operational metrics over a trailing window (`days` `1..365`, default `30`): audit effort (findings, review completion, scan duration), cost (`llm_cost_usd`, `audit_price_usd`, gross margin, `cost_per_audit_usd`), and monitor reliability (success rate, regressions/fixed, `median_hours_to_resolution` — approximate episode pairing, `unresolved_regressions`). Scan caps: 2,000 audits / 500 monitors (`audits_capped`, `monitors_capped`). |
| `GET` | `/incidents` | Bearer | Derived incident history from monitor run records (`days` `1..3650`, default `90`; `status=open|resolved|all`; `limit`/`offset`). A regression episode opens on `new_regressions_count > 0` and resolves on a later run with `fixed_count > 0`; open episodes are always included regardless of window, resolved episodes must have opened within it. Episodes accumulate regressions while open; `fixed_count > 0` resolves (no per-finding attribution). Caps: 500 monitors, 200 runs/monitor (`monitors_capped`). |
| `GET` | `/digest` | Bearer | Org-scoped executive digest (`days` `1..365`, default `30`): audit ops, monitor reliability, incident counts + records, top-5 rules by findings, playbook outcome stats + holds rate, `report_version`, `capped` flag. Composes the same shared aggregations as `/ops/metrics`, `/knowledge/rules`, `/incidents`, and `/playbook-outcomes`. |
| `GET` | `/digest/markdown` | Bearer | Same digest rendered as branded markdown (`text/markdown`): scope & method, limitations, version stamp, disclaimer footer. |
| `POST` | `/monitors/{monitor_id}/run` | Bearer | Execute an immediate scan for `monitor_id`, diff against its `baseline_audit_id`, persist a `MonitorRunRecord`, dispatch configured alerts, and return `MonitorRunResult`. |
| `POST` | `/monitors/run-due` | Bearer or `X-Scheduler-Key` | Execute due monitors for the org (bounded by `max_runs`, default `10`), persisting a `MonitorRunRecord` per monitor with per-monitor failure isolation. Optional body: `{"webhook_url": "https://..."}` (SSRF-validated; overrides stored per-monitor webhook config for this sweep). Returns `DueMonitorsResult` (`results`, `truncated`, `remaining_due`). Rate-limited. |

### Playbooks (ADR-002)

Rule-keyed remediation guides. `GET /playbooks` returns the effective set: org-authored rows plus builtin library entries not shadowed by an enabled org playbook for the same `rule_id`. Builtin playbooks (`source="builtin"`, `org_id="*"`) are read-only; `PATCH`/`DELETE` on them returns `400` — create an org playbook for the same rule to override. `POST /playbooks` returns `409` when an enabled org playbook already exists for the rule. `PATCH` bumps `version`; outcomes pin the version applied.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/playbooks` | Bearer | Effective playbook list (`rule_id`, `limit`/`offset` filters). |
| `POST` | `/playbooks` | Bearer | Create an org playbook (`rule_id`, `title`, `summary`, `steps`, optional `patch_kind_hint`/`wcag_criterion`/`aoda_section`). Rate-limited. |
| `GET` | `/playbooks/{playbook_id}` | Bearer | Fetch one playbook (org row or builtin). |
| `PATCH` | `/playbooks/{playbook_id}` | Bearer | Update an org playbook; bumps `version`. |
| `DELETE` | `/playbooks/{playbook_id}` | Bearer | Delete an org playbook; historical outcomes are retained. |
| `GET` | `/playbooks/{playbook_id}/outcomes` | Bearer | Outcome history plus stats (`by_status`, `holds_rate` = verified_fixed / resolved). |
| `GET` | `/playbook-outcomes` | Bearer | Org-scoped outcome list (`playbook_id`, `monitor_id`, `status`, `limit`/`offset` filters). |
| `POST` | `/playbook-outcomes/{outcome_id}/dismiss` | Bearer | Mark an open outcome `dismissed` (terminal). `404` cross-tenant/missing, `409` when already `recurred`/`dismissed`. |
| `POST` | `/audits/{audit_id}/findings/{finding_id}/playbook` | Bearer | Apply a playbook to a finding (`{"playbook_id", "monitor_id"?}`); records a `PlaybookOutcome(status="applied")` pinned to playbook version + `component_fingerprint`. `monitor_id` auto-resolves via baseline audit or target URL when omitted. `400` on rule mismatch, `409` on duplicate application. Rate-limited. |

Outcome statuses derive from monitor run diffs inside `execute_monitor_run`: `applied` → `verified_fixed` when a later run's `fixed` list contains the same `(rule_id, component_fingerprint)`; `verified_fixed` → `recurred` on a subsequent `NEW_REGRESSION` for the same pair. `dismissed` and `recurred` are terminal.

### Policies (ADR-003)

Org-scoped, versioned assertion sets evaluated deterministically over immutable `FindingEvidence` at audit ingest (`POST /audits` and monitor runs) and re-evaluated over the org's 50 most recent audits when `PATCH` changes `rules` or `enabled`. Each clause fails when a matching finding's severity ranks worse than `max_open_severity` (`minor < moderate < serious < critical`); `rule_id: null` is a wildcard clause, `required: false` downgrades a violation to a `warn` verdict. Evaluation status: `fail` if any required clause fails, else `warn` if only informational clauses trip, else `pass`. `blocks_export` is schema-reserved but not enforced — certified export still requires signed reviews. At most one policy per org may have `is_default: true`. `rule_id` values are validated against the known scanner rule registry; unknown IDs return `400`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/policies` | Bearer | Org policy list (`limit`/`offset`). |
| `POST` | `/policies` | Bearer | Create a policy (`name`, `description?`, `is_default?`, `rules[]`). Rate-limited. `400` on unknown `rule_id`. |
| `GET` | `/policies/{policy_id}` | Bearer | Fetch one policy. |
| `PATCH` | `/policies/{policy_id}` | Bearer | Partial update; bumps `version` and re-evaluates recent audits when `rules`/`enabled` change. `rules: null` is rejected (`400`). |
| `DELETE` | `/policies/{policy_id}` | Bearer | Delete a policy; historical evaluations are retained. |
| `GET` | `/policies/{policy_id}/evaluations` | Bearer | Verdict history (`audit_id`, `status`, `limit`/`offset` filters); each row pins `policy_version`. |
| `GET` | `/audits/{audit_id}/policy-evaluations` | Bearer | All policy verdicts recorded for one audit. |

### Dependency intelligence (ADR-004)

Per-audit crawl topology persisted as operational metadata beside the signed `AuditBundle`. Every audit path (`POST /audits` and monitor runs) records a `CrawlGraph`: discovered `GraphNode`s (`html_page`/`pdf`, `scanned=false` marks frontier URLs cut off by crawl bounds) and observed `GraphEdge`s (`html_link`/`pdf_link`). Non-crawl scanner backends yield a single-node graph rooted at the audit target, so the endpoints work uniformly.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/audits/{audit_id}/graph` | Bearer | Persisted `CrawlGraph` for one audit (`404` unknown audit or no graph). |
| `GET` | `/audits/{audit_id}/impact` | Bearer | Per-rule impact breakdown for one audit: `findings`, distinct `components`/`pages`, `worst_severity` per `rule_id`, sorted by findings desc. |
| `GET` | `/knowledge/components` | Bearer | Cross-audit component-fingerprint registry read from persisted rows accumulated at audit ingest (full history; backfilled from the 2000 most recent audits on first read for pre-upgrade orgs — `capped` flags truncation): per `component_fingerprint` → `rule_ids`, `audits_affected`, `pages_affected`, `last_seen_at_utc`. Filters: `component_fingerprint`, `limit`/`offset`; `rule_id`-filtered queries fall back to computing over the 500 most recent audits. |

### Defensibility report

Org-scoped export composing knowledge depth, operational reliability, policy verification, playbook outcomes, integration coverage, and the packaged golden-set benchmark scorecard (`smb-accessibility-benchmark-v1`, run once per process with deterministic synthesis — no LLM calls on the request path).

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/defensibility` | Bearer | Structured defensibility report (`days` `1..365`, default `30`): audits/rules/components tracked, signed-evidence counts, monitor reliability, policy totals + verdict distribution, playbook outcome stats + holds rate, monitor/webhook coverage, benchmark scorecard (`precision`, `recall`, `unverified_claims`, `gate_passed`), `capped` flag. |
| `GET` | `/defensibility/markdown` | Bearer | Same report rendered as branded markdown (`text/markdown`): scope & method, per-section figures, validation scorecard, limitations, version stamp, disclaimer footer. |

### Billing

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/webhooks/stripe` | `Stripe-Signature` | Verify Stripe webhook signature against `STRIPE_WEBHOOK_SECRET`, deduplicate by `event.id`, and return `{"status": "processed" | "duplicate"}`. |

---

## Webhook Security

### Per-Monitor Alert Configuration

Each `MonitorSchedule` can store its own alert destination via `webhook_url` + `webhook_secret_ref` (set at create time or via `PATCH /monitors/{monitor_id}`). A per-call `webhook_url` on `POST /monitors/run-due` overrides the stored config for every monitor in that sweep. Signing-secret resolution is fail-closed:

1. `SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>` where `<ORG>` is the uppercase hex encoding of the monitor's org_id UTF-8 bytes (injective — distinct org_ids never collide; compute via `python -c "print('ORG_ID'.encode().hex().upper())"`), and `<REF>` is the monitor's `webhook_secret_ref` (charset `[A-Z0-9_]+`), or
2. the `webhook_secret` / `--webhook-secret` argument when supplied (internal API only — the CLIs accept secrets via `SERVICECORE_WEBHOOK_SECRET[_<ORG>_<REF>]` env vars, never argv), or
3. the global `SERVICECORE_WEBHOOK_SECRET`, or
4. unsigned delivery.

If a monitor configures `webhook_secret_ref` but the corresponding env var is unset, the alert is **not sent** — the run records `alert_outcome="failed"` and an `alert.failed` event with a `reason` is persisted (fail-closed on ref miss).

### Delivery, Retry & Audit Events

When a monitor run detects `new_regressions > 0`, ServiceCore validates `webhook_url` against SSRF (`validate_public_url`) and POSTs the alert with up to **3 total attempts** (exponential backoff on transport errors and non-2xx; `SSRFBlockedError` fails immediately without retry). Every attempt outcome is persisted:

- `alert.delivered` / `alert.failed` `AuditEvent`s under `actor_sub="system:monitor-scheduler"`, keyed to the run's real `audit_id`, with JSON `detail` = `{payload, webhook_url, attempts, signed}` (+ `reason` on failure, + `event` when the payload is not a regression alert).
- Failed monitor executions write `monitor_runs` rows with `run_outcome="failed"`, a `monitor.run_failed` event keyed to `audit_id="monitor:{monitor_id}"`, **and** a `monitor_run.failed` webhook delivery to the monitor's configured `webhook_url` (same signing/retry/fail-closed rules; its `alert.*` event detail carries `event="monitor_run.failed"` and is replayable via `alert-replay`).
- These events appear in `GET /audits/{audit_id}/events` for the producing audit and can be replayed with `servicecore alert-replay <event_id> --db-path <db>` (see OPERATIONS.md).

Deliveries send canonical JSON (`sort_keys=True`, compact separators) and the following headers:

| Header | Description |
| --- | --- |
| `X-ServiceCore-Event` | Event type identifier (`monitor.regression` for new-regression alerts, `monitor_run.failed` for run-failure notifications). |
| `X-ServiceCore-Timestamp` | Unix timestamp (seconds) when the webhook was dispatched. Used with `X-ServiceCore-Signature-256` to enforce replay-window protection. |
| `X-ServiceCore-Signature-256` | HMAC-SHA256 signature formatted as `sha256=<hex_digest>` over `<timestamp>.<raw_body>` (or `<raw_body>` when `timestamp_header` is omitted), computed with the resolved secret from the chain above (omitted when unsigned). |

### Verifying Signatures

Consumers can verify incoming webhook deliveries in constant time with replay-window protection (`max_age_seconds=300` by default) using `verify_webhook_signature` from `servicecore.alerts`:

```python
from servicecore.alerts import verify_webhook_signature

is_valid = verify_webhook_signature(
    raw_body=request_body_bytes,
    signature_header=headers.get("X-ServiceCore-Signature-256"),
    secret=os.environ["SERVICECORE_WEBHOOK_SECRET"],
    timestamp_header=headers.get("X-ServiceCore-Timestamp"),
    max_age_seconds=300,
)
if not is_valid:
    raise ValueError("Invalid or expired ServiceCore webhook signature")
```

When `timestamp_header` is provided, `verify_webhook_signature` rejects non-integer timestamps and any delivery where `abs(now - timestamp) > max_age_seconds` (`300` seconds / 5 minutes by default), then verifies the HMAC-SHA256 digest over `<timestamp>.<raw_body>`.

---

## Standard Error Codes

| Status Code | Meaning | Common Causes |
| --- | --- | --- |
| `400` | Bad Request | Scanner execution failure (`ScannerError`), invalid Stripe signature, malformed webhook JSON, or missing Stripe event `id`. |
| `401` | Unauthorized | Missing `Authorization: Bearer` header, invalid token format, bad HMAC signature, or expired `exp` claim. |
| `404` | Not Found | Audit, finding, monitor, or baseline audit does not exist (or belongs to another `org_id`), or `POST /dev/token` called when `SERVICECORE_DEV_MODE != 1`. |
| `409` | Conflict | Export or publish attempted while findings remain `PENDING`, bundle digest verification failed, or `DELETE /audits/{audit_id}` targeted an audit referenced as a monitor baseline. |
| `413` | Payload Too Large | Request body exceeds the 1 MiB (`1,048,576` bytes) limit. |
| `422` | Unprocessable Content | Request schema validation failure, SSRF-blocked target/webhook URL, unsafe HTML in `edited_after_snippet`, or patch-binding mismatch. |
| `429` | Too Many Requests | Sliding-window rate limit exceeded on `POST /audits`, `POST /monitors`, `POST /monitors/{monitor_id}/run`, `POST /monitors/run-due`, `POST /playbooks`, or `POST /audits/{audit_id}/findings/{finding_id}/playbook`. Includes a `Retry-After` header (seconds). |
