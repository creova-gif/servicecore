# ADR-002: Playbooks v1 — rule-keyed remediation knowledge with outcome tracking
- **Status:** Accepted
- **Owner:** Justin Mafie

## Context

The ops-intelligence plan (`docs/plans/2026-12-03-service-operational-intelligence.md`,
Phase 3) calls for a "playbook library v1: rule-keyed patch templates, org
overrides, outcome tracking (did the finding recur?)". Today remediation
knowledge is implicit: `RemediationPatch` records are synthesized per-audit
(`synthesized_by: claude | deterministic_template | human_edit`) and reviews
record APPROVED/EDITED/REJECTED, but nothing accumulates *across* audits —
each new finding on the same rule starts from scratch, and there is no way to
answer "did the fix we recommended actually hold?"

We already have the raw material for outcome tracking: `monitor_runs` diff
counts (`new_regressions_count`, `fixed_count`), `DiffItem.component_fingerprint`
+ `rule_id`, incident derivation in `incidents.py`, and the per-rule knowledge
aggregation in `GET /knowledge/rules`. What is missing is a first-class,
org-scoped entity that (a) stores reusable remediation guidance keyed by rule,
and (b) links that guidance to observed outcomes.

Constraints from the plan's guardrails: no generic workflow engine, no
auto-remediation writes to customer sites, human review gate preserved, org-scoped
auth, deterministic-first.

## Decision

### Entity: `Playbook`

A versioned, org-scoped remediation guide bound to a detection rule.

```python
class Playbook(BaseModel):
    playbook_id: str            # pb_<uuid>
    org_id: str
    rule_id: str                # e.g. "image-alt", "pdf-tagged"
    title: str
    summary: str                # why this matters (WCAG/AODA framing)
    steps: list[str]            # ordered remediation steps (markdown-ish text)
    patch_kind_hint: PatchKind | None   # html_diff | pdf_tag_action guidance
    wcag_criterion: str
    aoda_section: str
    source: Literal["builtin", "org"]   # builtin = shipped defaults, org = user-authored
    version: int                # bumped on edit; outcomes pin the version used
    enabled: bool = True
    created_at_utc / updated_at_utc
```

Keyed by `(org_id, rule_id)` with at most one *enabled* playbook per rule per
org; org-authored playbooks shadow builtin defaults for that org (builtin rows
live under a reserved `org_id="*"` or are materialized per-org on first read —
see Alternatives).

### Entity: `PlaybookOutcome`

Append-only observation linking a playbook application to what monitoring later
observed. Deliberately thin — outcomes are *derived*, not self-reported:

```python
class PlaybookOutcome(BaseModel):
    outcome_id: str
    org_id: str
    playbook_id: str
    playbook_version: int       # the version the reviewer actually saw
    audit_id: str               # audit where the finding/playbook surfaced
    monitor_id: str | None      # monitor whose runs provide outcome evidence
    component_fingerprint: str  # the specific component the finding was on
    rule_id: str
    applied_at_utc: datetime    # when a reviewer marked it applied/verified
    status: Literal["applied", "verified_fixed", "recurred", "dismissed"]
    evidence_run_id: str | None # monitor run that proved fixed/recurred
    resolved_at_utc: datetime | None
```

`status` transitions are derived from monitor run diffs, not user claims:
`applied` (reviewer accepted the playbook for a finding) → `verified_fixed`
when a subsequent run's `fixed` list contains the same
`(rule_id, component_fingerprint)` → `recurred` if a later run shows
`NEW_REGRESSION` for the same pair while status was `verified_fixed`.
`dismissed` is terminal and user-set.

### Store

Two new tables in `SQLiteAuditStore` (`playbooks`, `playbook_outcomes`) plus
`InMemoryAuditStore` parity, following the existing JSON-blob + typed-column
pattern. New `AuditStore` protocol methods: `save_playbook`,
`get_playbook`, `list_playbooks_for_org`, `update_playbook`,
`delete_playbook`, `record_playbook_outcome`, `get_playbook_outcome`,
`update_playbook_outcome`, `list_playbook_outcomes`.

### API surface

- `GET /playbooks` — list effective playbooks for org (org overrides + builtin
  fallbacks), optional `?rule_id=` filter
- `POST /playbooks` — create org playbook (validates rule_id against known
  rules; 409 on duplicate enabled rule binding)
- `GET /playbooks/{id}` / `PATCH /playbooks/{id}` / `DELETE /playbooks/{id}`
- `GET /playbooks/{id}/outcomes` — outcome history + aggregate stats
  (applied / verified_fixed / recurred counts → "holds rate")
- `POST /audits/{id}/findings/{fid}/playbook` — attach/apply a playbook to a
  finding: records a `PlaybookOutcome(status="applied")` pinned to the
  playbook version and the finding's `component_fingerprint`. This is the
  only write path; it does not modify the finding or its review.
- Outcome derivation runs inside `execute_monitor_run` after diff computation:
  for each open outcome on that monitor, check the new `DiffReport` and
  transition status. Reuses the T1 claim — no extra concurrency surface.

### Builtin library v1

Ship ~5–10 deterministic playbooks covering the most common axe/pdf rules
(e.g. `image-alt`, `label`, `color-contrast`, `pdf-tagged`), authored as data
(not code) so they version independently. Builtin content is advisory text +
step lists; it never contains executable patches.

## Alternatives Considered

- **Extend `RemediationPatch` with a `playbook_id` field** — rejected: patches
  are per-finding evidence-bound artifacts inside signed bundles; retrofitting
  them couples immutable evidence to mutable guidance. Playbooks sit *beside*
  findings, referenced by outcome records.
- **Generic workflow engine / DAG of steps** — rejected per plan non-goals.
  v1 playbooks are ordered text steps + hints, not executable workflows.
- **Materialize builtin playbooks per-org on creation** — simpler reads but
  duplicates rows and complicates "did the builtin change?"; rejected in favor
  of read-time fallback (org row wins, else builtin).
- **Self-reported outcomes (user marks "fixed")** — rejected: unverifiable and
  gameable. Outcomes derive from monitor diffs, which are already signed
  evidence.
- **Auto-apply patches on monitor success** — rejected: violates the human
  review gate and the "automated detection ⊂ assessment" brand claim.

## Consequences & Failure Modes

- **Schema growth is bounded**: two tables, JSON blobs for steps; no migration
  framework exists, so `_init_schema` gains `CREATE TABLE IF NOT EXISTS` —
  consistent with current practice.
- **Outcome attribution is approximate**: matching on
  `(rule_id, component_fingerprint)` assumes fingerprints are stable across
  audits. If the crawler's fingerprinting changes, outcomes may fail to match —
  acceptable for v1 (worst case: outcome stays `applied`); revisit if
  fingerprints prove unstable.
- **Builtin playbook drift**: builtin rows are code-shipped; orgs that edited
  a shadowing org-playbook won't see builtin updates — intended (explicit
  override semantics), documented in API docs.
- **No PII/secrets in steps**: playbook `steps` are org-visible text; store
  validation rejects step content that looks like credentials (simple pattern
  check) — same posture as `webhook_secret_ref` env-var indirection.
- **Phase gating**: ships behind existing org auth; workbench UI (playbook
  browser + "holds rate" on the Ops panel) is a follow-up PR after the API
  lands.
