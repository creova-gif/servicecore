# ADR-003: Policy verification v1 — org-scoped, versioned policy packs evaluated over audit findings
- **Status:** Accepted
- **Owner:** Justin Mafie

## Context

The ops-intelligence plan (`docs/plans/2026-12-03-service-operational-intelligence.md`,
capability row "Policy verification") calls for moving from the *implicit* rule
registry — `FindingEvidence.rule_id` + `wcag_criterion` + `aoda_section` +
`severity`, where "compliance" currently means "zero unresolved findings" — to
explicit, org-defined, versioned **policy packs**: named sets of assertions like
"no `critical` findings", "WCAG 2.1 AA criteria must have zero `serious`+", or
"`pdf-tagged` must pass". The plan also names export-policy checks and drift
detection as goals.

What exists today:

- Deterministic findings with stable `rule_id`/`severity`/`wcag_criterion`/
  `aoda_section` fields (`FindingEvidence`), deduplicated per audit.
- `FindingReview` (PENDING/APPROVED/REJECTED/EDITED) — but reviews are a
  separate human gate, not part of the immutable evidence bundle.
- Certified export (`POST /audits/{id}/export`) which already enforces
  "every non-rejected finding must be signed" — an *implicit* export policy
  hard-coded in `UnsignedFindingError`.
- Playbooks (ADR-002) for remediation guidance — a different lifecycle:
  playbooks say *how to fix*; policies say *what must be true*.
- Monitor diffs + incidents for regression tracking over time.

What is missing: a first-class, org-scoped policy entity, evaluation of each
audit against the effective policy, and a verdict surface (API + workbench)
that answers "does this service meet our policy?" and "did the verdict change?"

Constraints from the plan's guardrails: no generic workflow engine, no
auto-remediation, human review gate preserved, org-scoped auth,
deterministic-first, evidence-bound (policy evaluations must be attributable
to a specific policy version and audit).

## Decision

### Entity: `Policy`

A versioned, org-scoped named assertion set.

```python
class PolicyRule(BaseModel):
    rule_id: str | None          # specific detection rule, or None = wildcard
    max_open_severity: SeverityLevel | None  # e.g. "serious" → fails on critical only
    required: bool = True        # False = informational clause (never fails)
    blocks_export: bool = False  # reserved; v1 evaluates only, does not gate

class Policy(BaseModel):
    policy_id: str               # pol_<uuid>
    org_id: str
    name: str
    description: str = ""
    version: int                 # bumped on edit
    enabled: bool = True
    rules: list[PolicyRule]
    created_at_utc / updated_at_utc
```

An org may have several policies (e.g. "WCAG 2.2 AA floor", "PDF/UA for
invoices"), at most one marked `default` for implicit evaluation. There are no
builtin policy rows in v1 — orgs author their own, optionally seeded from a
static template list shipped as data (same pattern as the playbook library but
read-only suggestions, not shadowable entities).

### Entity: `PolicyEvaluation`

Append-only, derived verdict — computed, never self-reported (same posture as
`PlaybookOutcome`):

```python
class PolicyEvaluation(BaseModel):
    evaluation_id: str
    org_id: str
    policy_id: str
    policy_version: int          # pins the exact assertion set evaluated
    audit_id: str                # evidence anchor
    monitor_id: str | None
    status: Literal["pass", "fail", "warn"]   # fail = any required clause violated
    clause_results: list[ClauseResult]        # per-rule pass/fail + counts
    evaluated_at_utc: datetime
```

### Evaluation semantics (v1)

- Evaluated **over `FindingEvidence` only** — immutable bundle data. Review
  status is deliberately excluded: a REJECTED finding is still evidence that
  the defect exists; whether it blocks *export* is the existing
  `UnsignedFindingError` gate's job, not the policy engine's. Review-aware
  clauses ("all findings must be APPROVED") are a documented v2 candidate.
- For each `PolicyRule`: count findings matching `(rule_id | wildcard)` grouped
  by severity; clause fails when any finding exceeds `max_open_severity`
  (ordering `minor < moderate < serious < critical`). `required=False` clauses
  contribute `warn`, never `fail`. `status = fail` if any required clause fails,
  else `warn` if any informational clause trips, else `pass`.
- Evaluations are written at audit-ingest time for every enabled org policy,
  and **re-evaluated lazily** when a policy's `version` changes (new version →
  new evaluation rows for the org's recent audits, capped window) so verdict
  history stays attributable per version.
- `blocks_export` is stored but **not enforced in v1** — export gating changes
  the certified-export contract and should land only with customer evidence;
  the field exists so the schema doesn't need a migration when it does.

### Drift detection

Not a new entity — derived on read. `GET /policies/{id}/evaluations` returns
evaluations ordered by audit time; consecutive-audit verdict transitions
(`pass→fail`, `fail→pass`) per `(policy_id, target_url)` are the drift signal,
composable with the existing incident derivation later. Policy *version*
changes are visible via `policy_version` on each evaluation, separating
"content regressed" from "policy got stricter".

### Store

Two new tables (`policies`, `policy_evaluations`) in `SQLiteAuditStore` plus
`InMemoryAuditStore` parity, JSON-blob + typed-column pattern per ADR-002.
Protocol methods: `save_policy`, `get_policy`, `list_policies_for_org`,
`update_policy`, `delete_policy`, `save_policy_evaluation`,
`list_policy_evaluations` (filters: `policy_id`, `audit_id`, `status`,
`limit`/`offset`).

### API surface

- `GET /policies` — org policies (+ seeded templates when `?include_templates=`)
- `POST /policies` — create (validates rule_ids against the known-rule
  registry used by playbooks; `max_open_severity` required iff `rule_id` set)
- `GET/PATCH/DELETE /policies/{id}` — PATCH bumps `version`, triggers
  re-evaluation of recent audits
- `GET /policies/{id}/evaluations` — verdict history, `?audit_id=`/`?status=`
- `GET /audits/{id}/policy-evaluations` — all policy verdicts for one audit
- Workbench: Policies section in the Ops panel (verdict list + per-clause
  detail), follow-up PR after API lands — same sequencing as playbooks.

## Alternatives Considered

- **CEL/OPA/Rego expression engine** — rejected: a general-purpose policy
  language is a large dependency and attack surface for assertions our fixed
  clause grammar already covers; violates "no generic workflow engine".
- **Single org-level severity threshold** (e.g. `org.max_finding_severity`) —
  rejected: can't express per-rule requirements ("`pdf-tagged` must pass"),
  can't version, can't produce per-clause evidence.
- **Evaluate over findings + reviews** — rejected for v1: reviews mutate after
  ingest, so evaluation would be non-deterministic w.r.t. the signed bundle;
  keeping evaluation evidence-bound preserves the "automated detection ⊂
  assessment" brand claim. Revisit as v2 with explicit `evaluated_against`
  semantics.
- **Gate `POST /audits/{id}/export` on policy verdicts now** — rejected:
  changes the certified-export contract before any customer has defined a
  policy; `blocks_export` is schema-reserved instead.
- **Re-purpose playbooks as policies** — rejected: playbooks are remediation
  guidance (ADR-002); policies are compliance assertions with verdicts. A
  rule can have both; they answer different questions.

## Consequences & Failure Modes

- **Schema growth bounded**: two tables, JSON blobs for `rules`/`clause_results`;
  `CREATE TABLE IF NOT EXISTS` per current practice, no migration framework.
- **Evaluation cost**: per-audit × per-policy is O(findings × rules) — trivial
  at current scale; re-evaluation on policy edit is capped to recent audits.
- **Wildcard ambiguity**: `rule_id=None` clauses match all findings —
  validation requires `max_open_severity` so a bare wildcard can't silently
  pass/fail everything; documented in API docs.
- **Verdict vs. review confusion**: a `pass` policy verdict does *not* mean
  exportable — export still requires signed reviews. API docs and workbench
  copy must keep these distinct to avoid implying certification.
- **Rule-registry drift**: policy rules validate against the same known-rule
  set as playbooks; when scanners add rules, policies don't auto-extend —
  orgs opt in per rule. Wildcard clauses cover "everything else" cases.
- **Phase gating**: ships behind org auth; workbench UI is a follow-up PR;
  `blocks_export` enforcement and review-aware clauses are explicit non-goals
  for v1 pending customer evidence.
