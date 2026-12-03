# ADR-004: Dependency intelligence v1 — persisted crawl graphs, component-fingerprint registry, impact analysis
- **Status:** Proposed
- **Owner:** Justin Mafie

## Context

The ops-intelligence plan (`docs/plans/2026-12-03-service-operational-intelligence.md`,
Phase 2) calls for dependency intelligence: "persist crawl graph (pages + links +
PDFs) per audit in store; `GET /audits/{id}/graph`; component-fingerprint registry
across audits; impact analysis: 'selector/rule X affects N pages/components'".

What exists today:

- `SiteCrawlScanner.scan` already walks same-origin pages (`max_pages` ≤ 20),
  discovers PDF links (`max_pdfs` ≤ 20), extracts same-origin HTML links for
  frontier expansion, and tracks `crawled_pages`, `discovered_pdfs`, and
  `affected_pages` (`(rule_id, component_fingerprint)` → page count, folded
  into finding `description` as `[affected_pages=N]` text).
- `FindingEvidence` carries `target_url`, `target_selector`, and
  `component_fingerprint` per finding — enough to reconstruct *which pages* a
  rule/component affects, but not *how pages link to each other*.
- All of the crawler's graph data is discarded when `scan()` returns
  `list[FindingEvidence]`.

What is missing: a persisted, queryable record of what was crawled (nodes +
edges), a cross-audit registry of component fingerprints, and a read surface
for impact ("this rule/selector affects N pages/components").

Constraints: crawler bounds already cap scope (`max_pages`/`max_pdfs`,
`crawl_budget_seconds`, `max_html_bytes`); org-scoped auth; the signed
`AuditBundle`/evidence digest must not change shape (graph is operational
metadata like `monitor_runs`, not signed evidence); deterministic-first.

## Decision

### Schema: `CrawlGraph`

```python
class GraphNode(BaseModel):
    url: str                  # canonicalized
    kind: Literal["html_page", "pdf"]
    scanned: bool             # False for frontier nodes discovered but not scanned

class GraphEdge(BaseModel):
    source_url: str           # page the link was found on
    target_url: str
    kind: Literal["html_link", "pdf_link"]

class CrawlGraph(BaseModel):
    audit_id: str
    org_id: str
    root_url: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    crawled_at_utc: datetime
```

Nodes are *discovered* URLs (pages enqueued + PDFs found), not just scanned
ones — `scanned=False` marks frontier nodes cut off by `max_pages`/budget, so
the graph honestly shows coverage bounds. Edges are observed links only;
no inference.

### Capture

`SiteCrawlScanner` gains a `last_graph: CrawlGraph | None` attribute populated
during `scan()` — nodes/edges recorded in the same pass that already extracts
links and PDF candidates (no extra fetches, no protocol change to
`ScannerBackend.scan`). Non-crawl scanners produce no graph; the persist
helper synthesizes a single-node graph (`root_url`, `scanned=True`) so
`GET /audits/{id}/graph` works uniformly.

`run_audit` gains an optional `graph_sink: list[CrawlGraph] | None` parameter;
when provided, the post-scan graph is appended. CLI callers are unaffected.

### Store

One new table `audit_graphs` (`org_id`, `audit_id` PK, `graph_json`,
`created_at_utc`) in `SQLiteAuditStore` + `InMemoryAuditStore` parity —
same JSON-blob pattern as `monitor_runs`. Protocol methods:
`save_audit_graph`, `get_audit_graph`. Graph rows are written at ingest next
to `store.save(bundle)` in `create_audit_endpoint` and `execute_monitor_run`.
They are *not* part of the signed bundle and are not covered by
`prune_audits` cascade in v1 (graphs are small; revisit with retention).

### API surface

- `GET /audits/{id}/graph` — the persisted `CrawlGraph` for an audit
  (`404` cross-tenant/missing).
- `GET /knowledge/components` — cross-audit component-fingerprint registry:
  per `component_fingerprint`, aggregate `rule_ids`, `audits_affected`,
  `pages_affected` (distinct `target_url`s), `last_seen_at_utc`; bounded scan
  (500 most recent org bundles, `capped` flag), `rule_id`/`component_fingerprint`
  filters, `limit`/`offset`.
- `GET /audits/{id}/impact` — per-audit impact breakdown: group the bundle's
  findings by `rule_id` → `components` (distinct fingerprints), `pages`
  (distinct `target_url`s), `findings` count, worst severity. Answers
  "which rules hit how much of this service" for one audit.

### Workbench

Follow-up PR after API lands (same sequencing as playbooks/policies): graph
viewer on the audit detail + a Components section in the Ops panel.

## Alternatives Considered

- **Embed `CrawlGraph` inside `AuditBundle`** — rejected: changes the signed
  evidence schema and invalidates the digest contract for existing bundles.
  Graph is operational metadata, like `monitor_runs`; a side table keeps the
  evidence boundary clean.
- **Change `ScannerBackend.scan` to return `(findings, graph)`** — rejected:
  breaks every scanner implementation and test mock for data only one
  scanner type produces. `last_graph` attribute + optional sink is additive.
- **Reconstruct the graph from findings alone** — rejected: findings carry
  `target_url` but not link structure; page-to-page edges would be
  unrecoverable. The crawler already observes edges — capture them.
- **Persist edges only for scanned pages** — rejected: frontier nodes cut by
  `max_pages` are exactly the coverage-boundary signal; recording them as
  `scanned=False` nodes makes truncation visible instead of silent.
- **Full site-map / cross-audit graph merging** — deferred: v1 graphs are
  per-audit snapshots; a merged org graph is a v2 aggregation question.

## Consequences & Failure Modes

- **Scan cost unchanged**: edges/nodes are recorded from data the crawler
  already fetches and parses; no additional requests.
- **Graph size bounded**: `max_pages ≤ 20`, `max_pdfs ≤ 20`, edges ≤
  pages × links-per-page (same-origin, deduped by `visited_pages`) — worst
  case a few hundred rows of JSON per audit.
- **Fingerprint stability**: the registry inherits the same
  `(component_fingerprint)` stability assumption as playbook outcomes
  (ADR-002); if crawler fingerprinting changes, registry rows accumulate
  under new fingerprints — acceptable, `last_seen` exposes drift.
- **Non-crawl audits get trivial graphs**: single-node graphs are honest but
  low-information; the endpoint still returns them for uniformity.
- **No retroactive graphs**: audits created before this ships have no graph
  row → `404` on `/audits/{id}/graph`; documented, not backfilled.
- **Retention**: `audit_graphs` rows are not pruned by `prune_audits` in v1;
  size is bounded per audit but unbounded over time — fold into the T8-style
  retention pass if it becomes material.
