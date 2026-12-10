# Business Model — ServiceCore

## What we sell

**Verified accessibility evidence for web services.** Customers point
ServiceCore at their web properties; it produces signed, reviewable,
digest-verifiable audit bundles — findings with DOM evidence, WCAG/AODA
mappings, crawl-graph impact analysis, continuous monitoring with
regression/fix tracking, SARIF export, GitHub issue publishing, policy
verdicts, digests, and a defensibility report.

The buyer is an engineering or compliance lead who must *prove* their
service's accessibility posture to customers, auditors, or regulators —
not just claim it.

## Packaging (proposed — not yet live)

| Tier | Price (proposed) | Contents |
|---|---|---|
| Community | $0 (MIT self-hosted) | CLI + API + workbench, self-hosted, community support |
| Team | ~$49–99/mo per org | Managed hosting, continuous monitors, digests, defensibility export, GitHub publishing, support SLA-lite |
| Enterprise | custom | SSO/SCIM, policy authoring, dedicated retention, SLA, evidence-pack consulting |

Pricing is **hypothesis, not validated**. The audit telemetry field
`audit_price_usd` defaults to $1500/audit for exported evidence — that
number came from services-market comparables, not willingness-to-pay
research. Validate with design partners before enabling checkout.

## Monetization architecture — current state

**What exists:**
- Admin token API (`/admin/tokens` mint/list/revoke, `SERVICECORE_ADMIN_KEY`) — operator-driven onboarding with revocable, TTL-bounded org credentials; token strings never persisted. This is the tenant-identity foundation billing entitlements will attach to.
- Stripe webhook receiver (`POST /webhooks/stripe`) — signature-verified,
  idempotent via `record_stripe_event` + `processed_stripe_events`.
  It acknowledges events; it does **not** change any entitlement.
- Org-scoped API tokens (Bearer auth) — the tenant boundary billing
  would attach to.
- Audit telemetry incl. `audit_price_usd` field.

**What is missing (the billing gap):**
1. No Stripe products/prices/checkout sessions — nothing to buy.
2. No subscription state on orgs — no plan/tier/entitlement fields.
3. No entitlement enforcement — every org gets every feature today.
4. No customer/billing portal, no invoices, no dunning.
5. No trial management.

## Path to first revenue (recommended order)

1. **Manual invoicing for design partners** — sell 3–5 paid pilots via
   Stripe payment links *without* building checkout. Requires zero code;
   validates willingness-to-pay first.
2. **Entitlement schema** — add `plan`, `subscription_status`,
   `stripe_customer_id`, `stripe_subscription_id` to org records; extend
   the webhook to handle `checkout.session.completed`,
   `customer.subscription.*`, `invoice.payment_failed`.
3. **Checkout** — Stripe Checkout (hosted) → webhook → entitlement.
   Team tier only; Enterprise stays sales-led.
4. **Metering** — enforce monitor/audit quotas per plan; emit usage
   metrics already half-present in `/ops`.
5. **Portal** — Stripe Customer Portal for self-serve cancel/payment
   method updates.

Do **not** build billing UI before step 1 produces evidence someone will
pay. The site currently says "billing not yet enabled" — keep that
honest until checkout exists.

## Unit economics (to measure, not assume)

Per-audit cost drivers: Cloud Run request time, crawler fetch load,
optional LLM synthesis (off in `deterministic_only`), storage of bundles
+ graphs, GCS-FUSE SQLite I/O. `audit_price_usd` telemetry exists;
add infrastructure cost attribution before pricing Tier 2.

Target: gross margin >70% on Team tier. Deterministic-first design is
the margin protection — keep LLM synthesis opt-in and metered.

## Data rights

- Customer audit data is org-scoped; no cross-org pooling (see moat
  register MOAT-NETWORK-EFFECTS — deliberately not built).
- Exports (SARIF, digest, defensibility markdown, PDF) are the
  portability/offboarding story — customers can leave with their
  evidence. This is a feature, not a leak.
