# Threat Model

## Assets

- API credentials and tenant bearer tokens (`org_id` scoping).
- Tenant data: `AuditBundle`s, `MonitorSchedule`s, `MonitorRunRecord`s, and the chain-of-custody `AuditEvent` log.
- Execution integrity: evidence digests, signed webhook deliveries, SARIF/Code Scanning output.
- Downstream tools: GitHub Issues, webhook consumers, Stripe billing events.

## Trust Boundaries

- **Client → API:** Untrusted tenants; every tenant-scoped route requires an HMAC-SHA256 bearer token and filters strictly by `org_id`.
- **Scheduler → API:** Untrusted network callers hitting `POST /monitors/run-due`; `X-Scheduler-Key` is an *alternative* authenticator scoped to a single org via `SERVICECORE_SCHEDULER_KEY_<ORG_ID>` and is only consulted when no `Authorization` header is present.
- **API/CLI → Target URLs:** Monitor `target_url` and `webhook_url` values are validated by `validate_public_url` (SSRF) on write *and* on dispatch; DNS resolution must yield only global IPs.
- **Webhook consumer:** Receives HMAC-SHA256-signed `monitor.regression` and `monitor_run.failed` payloads; signature verification (`verify_webhook_signature`) enforces a 300-second replay window.
- **Secret material:** `SERVICECORE_AUTH_SECRET`, `SERVICECORE_WEBHOOK_SECRET[_<ORG>_<REF>]`, `SERVICECORE_SCHEDULER_KEY_<ORG_ID>`, `STRIPE_WEBHOOK_SECRET`, `ANTHROPIC_API_KEY` — env/secret-manager only, never persisted in the DB or emitted in events/logs. `webhook_secret_ref` stores only the *name* of the env var, never the secret.
- **Client → Gateway → Sandbox → Secret Manager / Storage:** GCP Secret Manager + OIDC for cloud deployments.

## Key Mitigations

- Strict Pydantic v2 schema validation on all inputs; 1 MiB request body limit; per-tenant rate limiting.
- `org_id` tenant scoping on every store read/write; cross-tenant access returns 404.
- Fail-closed webhook secret resolution: an unresolvable `webhook_secret_ref` suppresses delivery and records `alert.failed` rather than silently sending unsigned alerts.
- Evidence-bound synthesis: `validate_patch_binding` rejects selector/rule drift and unsafe HTML before sign-off; `sign_bundle`/`verify_bundle` gate all certified exports.
- Retention safety: `prune_audits` deletes only unsigned, unreferenced, expired audits; signed bundles and monitor baselines are never pruned; `monitor_runs.pruned` tombstones preserve run history without retaining audit content; `prune_monitor_runs` bounds run telemetry while `monitor_run_totals` keeps outcome counters monotonic.
- Run fencing: `execute_monitor_run` holds an atomic per-monitor claim (`monitor_run_claims`, 600s TTL, token-checked release) so scheduler retries/duplicate deliveries/manual overlap cannot double-scan or double-alert.
- **Known residual:** `validate_public_url` is hostname-based — a validated hostname can re-resolve to a private IP at connect time (DNS-rebinding TOCTOU). Deployments needing stronger egress guarantees must enforce them at the infrastructure layer (egress gateway/sidecar), since the check cannot pin IPs across the connect.
- `gitleaks` secret scanning and SARIF upload to GitHub Code Scanning in CI.
