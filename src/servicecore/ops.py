"""Org-scoped operational aggregations for the Service Operational Intelligence layer.

Pure computation over the AuditStore — no HTTP concerns. Shared by the
``/ops/metrics``, ``/knowledge/rules``, ``/incidents``, and ``/digest``
endpoints so each surface reports identical numbers for the same window.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any

from servicecore.schemas import (
    AuditBundle,
    ComponentRegistryEntry,
    MonitorRunRecord,
    MonitorSchedule,
    SeverityLevel,
)
from servicecore.store import AuditStore

_PAGE_SIZE = 200
_MAX_AUDITS = 2000
_MAX_MONITORS = 500
_MAX_RUNS_PER_MONITOR = 200


@dataclass
class OpsSnapshot:
    """Computed audit + monitor operational metrics for one org window."""

    audits_created: int = 0
    signed_audits: int = 0
    total_findings: int = 0
    pending_findings: int = 0
    reviewed_findings: int = 0
    review_completion_rate: float | None = None
    total_scan_duration_ms: int = 0
    mean_scan_duration_ms: float | None = None
    total_llm_cost_usd: float = 0.0
    mean_llm_cost_per_audit_usd: float | None = None
    total_audit_price_usd: float = 0.0
    mean_gross_margin_pct: float | None = None
    monitors_total: int = 0
    runs_in_window: int = 0
    successful_runs: int = 0
    failed_runs: int = 0
    success_rate: float | None = None
    total_new_regressions: int = 0
    total_fixed: int = 0
    median_hours_to_resolution: float | None = None
    unresolved_regressions: int = 0
    cost_per_audit_usd: float | None = None
    audits_capped: bool = False
    monitors_capped: bool = False


@dataclass
class RuleKnowledgeEntryData:
    """Per-(rule_id, severity) detection aggregate."""

    rule_id: str
    severity: SeverityLevel
    total_findings: int
    audits_affected: int
    by_review_status: dict[str, int]
    last_seen_at_utc: datetime | None


@dataclass
class RuleKnowledgeSnapshot:
    """Computed service-knowledge aggregates across audit history."""

    audits_scanned: int = 0
    capped: bool = False
    rules: list[RuleKnowledgeEntryData] = field(default_factory=list)


@dataclass
class MonitorRunWindow:
    """Monitors plus their recent run records for one org."""

    monitors: list[MonitorSchedule]
    runs_by_monitor: dict[str, list[MonitorRunRecord]]
    capped: bool


def compute_ops_snapshot(
    store: AuditStore,
    org_id: str,
    *,
    days: int,
    now: datetime | None = None,
) -> OpsSnapshot:
    """Aggregate audit telemetry and monitor reliability over ``days``."""
    now = now or datetime.now(UTC)
    cutoff = now - timedelta(days=days)

    all_audits, audits_capped = _collect_org_audits(store, org_id)
    audits_created = 0
    signed_audits = 0
    total_findings = 0
    pending_findings = 0
    reviewed_findings = 0
    total_scan_ms = 0
    total_llm_cost = 0.0
    telemetry_audits = 0
    total_price = 0.0
    margin_samples: list[float] = []
    for bundle in all_audits:
        if bundle.created_at_utc < cutoff:
            continue
        audits_created += 1
        if bundle.evidence_digest is not None and bundle.signed_at_utc is not None:
            signed_audits += 1
        total_findings += len(bundle.findings)
        review_status = {r.finding_id: r.status for r in bundle.reviews}
        for finding in bundle.findings:
            status_label = review_status.get(finding.finding_id, "PENDING")
            if status_label == "PENDING":
                pending_findings += 1
            else:
                reviewed_findings += 1
        telemetry = bundle.telemetry
        if telemetry is not None:
            telemetry_audits += 1
            total_scan_ms += telemetry.scan_duration_ms
            total_llm_cost += telemetry.llm_cost_usd
            total_price += telemetry.audit_price_usd
            margin_samples.append(telemetry.estimated_gross_margin_pct)

    monitor_window = collect_monitor_runs(store, org_id)
    runs_in_window = 0
    successful_runs = 0
    total_new_regressions = 0
    total_fixed = 0
    resolution_hours: list[float] = []
    unresolved_regressions = 0
    for monitor in monitor_window.monitors:
        runs = monitor_window.runs_by_monitor.get(monitor.monitor_id, [])
        window_runs = [run for run in runs if run.run_at_utc >= cutoff]
        if not window_runs:
            continue
        runs_in_window += len(window_runs)
        successful_runs += sum(
            1 for run in window_runs if run.run_outcome == "success"
        )
        total_new_regressions += sum(
            run.new_regressions_count or 0 for run in window_runs
        )
        total_fixed += sum(run.fixed_count or 0 for run in window_runs)
        open_since: datetime | None = None
        for run in sorted(window_runs, key=lambda r: r.run_at_utc):
            if open_since is not None and (run.fixed_count or 0) > 0:
                resolution_hours.append(
                    (run.run_at_utc - open_since).total_seconds() / 3600.0
                )
                open_since = None
            if (run.new_regressions_count or 0) > 0 and open_since is None:
                open_since = run.run_at_utc
        if open_since is not None:
            unresolved_regressions += 1

    return OpsSnapshot(
        audits_created=audits_created,
        signed_audits=signed_audits,
        total_findings=total_findings,
        pending_findings=pending_findings,
        reviewed_findings=reviewed_findings,
        review_completion_rate=(
            reviewed_findings / total_findings if total_findings else None
        ),
        total_scan_duration_ms=total_scan_ms,
        mean_scan_duration_ms=(
            total_scan_ms / telemetry_audits if telemetry_audits else None
        ),
        total_llm_cost_usd=total_llm_cost,
        mean_llm_cost_per_audit_usd=(
            total_llm_cost / telemetry_audits if telemetry_audits else None
        ),
        total_audit_price_usd=total_price,
        mean_gross_margin_pct=(
            sum(margin_samples) / len(margin_samples) if margin_samples else None
        ),
        monitors_total=len(monitor_window.monitors),
        runs_in_window=runs_in_window,
        successful_runs=successful_runs,
        failed_runs=runs_in_window - successful_runs,
        success_rate=(
            successful_runs / runs_in_window if runs_in_window else None
        ),
        total_new_regressions=total_new_regressions,
        total_fixed=total_fixed,
        median_hours_to_resolution=(
            float(median(resolution_hours)) if resolution_hours else None
        ),
        unresolved_regressions=unresolved_regressions,
        cost_per_audit_usd=(
            total_llm_cost / audits_created if audits_created else None
        ),
        audits_capped=audits_capped,
        monitors_capped=monitor_window.capped,
    )


def compute_rule_knowledge(
    store: AuditStore,
    org_id: str,
) -> RuleKnowledgeSnapshot:
    """Aggregate per-(rule_id, severity) detection history across audits."""
    aggregates: dict[tuple[str, SeverityLevel], dict[str, Any]] = {}
    audits_scanned = 0
    capped = False
    offset = 0
    while audits_scanned < _MAX_AUDITS:
        page = store.list_for_org(
            org_id,
            limit=min(_PAGE_SIZE, _MAX_AUDITS - audits_scanned),
            offset=offset,
        )
        if not page:
            break
        audits_scanned += len(page)
        for bundle in page:
            review_status_by_finding = {
                r.finding_id: r.status for r in bundle.reviews
            }
            for finding in bundle.findings:
                key = (finding.rule_id, finding.severity)
                entry = aggregates.setdefault(
                    key,
                    {
                        "total_findings": 0,
                        "audit_ids": set(),
                        "by_review_status": {},
                        "last_seen_at_utc": None,
                    },
                )
                entry["total_findings"] += 1
                entry["audit_ids"].add(bundle.audit_id)
                status_label = review_status_by_finding.get(
                    finding.finding_id, "UNREVIEWED"
                )
                counts = entry["by_review_status"]
                counts[status_label] = counts.get(status_label, 0) + 1
                seen_at = bundle.created_at_utc
                if (
                    entry["last_seen_at_utc"] is None
                    or seen_at > entry["last_seen_at_utc"]
                ):
                    entry["last_seen_at_utc"] = seen_at
        if len(page) < _PAGE_SIZE:
            break
        offset += _PAGE_SIZE
        if audits_scanned >= _MAX_AUDITS:
            capped = True
    rules = [
        RuleKnowledgeEntryData(
            rule_id=rule_id,
            severity=severity,
            total_findings=int(entry["total_findings"]),
            audits_affected=len(entry["audit_ids"]),
            by_review_status=dict(entry["by_review_status"]),
            last_seen_at_utc=entry["last_seen_at_utc"],
        )
        for (rule_id, severity), entry in sorted(aggregates.items())
    ]
    return RuleKnowledgeSnapshot(
        audits_scanned=audits_scanned, capped=capped, rules=rules
    )


def collect_monitor_runs(
    store: AuditStore,
    org_id: str,
    *,
    max_monitors: int = _MAX_MONITORS,
    page_size: int = _PAGE_SIZE,
    runs_per_monitor: int = _MAX_RUNS_PER_MONITOR,
) -> MonitorRunWindow:
    """Collect monitors and their recent run records for one org."""
    monitors: list[MonitorSchedule] = []
    runs_by_monitor: dict[str, list[MonitorRunRecord]] = {}
    monitors_scanned = 0
    capped = False
    offset = 0
    while monitors_scanned < max_monitors:
        monitor_page = store.list_monitors_for_org(
            org_id,
            limit=min(page_size, max_monitors - monitors_scanned),
            offset=offset,
        )
        if not monitor_page:
            break
        monitors_scanned += len(monitor_page)
        monitors.extend(monitor_page)
        for monitor in monitor_page:
            runs_by_monitor[monitor.monitor_id] = store.list_monitor_runs(
                org_id,
                monitor.monitor_id,
                limit=runs_per_monitor,
                offset=0,
            )
        if len(monitor_page) < page_size:
            break
        offset += page_size
        if monitors_scanned >= max_monitors:
            capped = True
    return MonitorRunWindow(
        monitors=monitors, runs_by_monitor=runs_by_monitor, capped=capped
    )


@dataclass
class ComponentRegistryEntryData:
    """Cross-audit component-fingerprint aggregate (ADR-004)."""

    component_fingerprint: str
    rule_ids: list[str]
    audits_affected: int
    pages_affected: int
    last_seen_at_utc: datetime


def compute_component_registry(
    store: AuditStore,
    org_id: str,
    *,
    rule_id: str | None = None,
    component_fingerprint: str | None = None,
    audit_limit: int = 500,
) -> tuple[list[ComponentRegistryEntryData], bool]:
    """Aggregate component fingerprints across the most recent org audits.

    Returns ``(entries, capped)`` where entries are sorted by descending
    ``audits_affected`` and ``capped`` flags when the audit window truncated.
    """
    bundles = store.list_for_org(org_id, limit=audit_limit)
    aggregates = _aggregate_bundle_components(
        bundles, rule_id=rule_id, component_fingerprint=component_fingerprint
    )
    entries = [
        ComponentRegistryEntryData(
            component_fingerprint=fp,
            rule_ids=sorted(entry["rule_ids"]),
            audits_affected=len(entry["audits"]),
            pages_affected=len(entry["pages"]),
            last_seen_at_utc=entry["last_seen"],
        )
        for fp, entry in aggregates.items()
    ]
    entries.sort(key=lambda e: (-e.audits_affected, e.component_fingerprint))
    return entries, len(bundles) >= audit_limit


def _aggregate_bundle_components(
    bundles: list[AuditBundle],
    *,
    rule_id: str | None = None,
    component_fingerprint: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Aggregate component fingerprints over bundles into mutable sets."""
    aggregates: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        for finding in bundle.findings:
            if rule_id is not None and finding.rule_id != rule_id:
                continue
            if (
                component_fingerprint is not None
                and finding.component_fingerprint != component_fingerprint
            ):
                continue
            entry = aggregates.setdefault(
                finding.component_fingerprint,
                {
                    "rule_ids": set(),
                    "audits": set(),
                    "pages": set(),
                    "last_seen": bundle.created_at_utc,
                },
            )
            entry["rule_ids"].add(finding.rule_id)
            entry["audits"].add(bundle.audit_id)
            entry["pages"].add(finding.target_url)
            entry["last_seen"] = max(entry["last_seen"], bundle.created_at_utc)
    return aggregates


def record_audit_components(store: AuditStore, bundle: AuditBundle) -> None:
    """Merge one persisted audit's findings into the component registry.

    Called wherever an ``AuditBundle`` is first persisted (manual POST
    and monitor-run ingest) so the registry accumulates full history
    instead of being recomputed over a capped audit window. Idempotent:
    re-saving the same audit merges identical sets.
    """
    aggregates = _aggregate_bundle_components([bundle])
    for fingerprint, agg in aggregates.items():
        existing = store.get_component_registry_entry(bundle.org_id, fingerprint)
        rule_ids = set(agg["rule_ids"]) | set(existing.rule_ids if existing else [])
        audit_ids = set(agg["audits"]) | set(existing.audit_ids if existing else [])
        pages = set(agg["pages"]) | set(existing.pages if existing else [])
        last_seen = max(
            agg["last_seen"],
            existing.last_seen_at_utc if existing else agg["last_seen"],
        )
        store.save_component_registry_entry(
            ComponentRegistryEntry(
                org_id=bundle.org_id,
                component_fingerprint=fingerprint,
                rule_ids=sorted(rule_ids),
                audit_ids=sorted(audit_ids),
                pages=sorted(pages),
                last_seen_at_utc=last_seen,
            )
        )


def remove_audit_components(store: AuditStore, bundle: AuditBundle) -> None:
    """Drop a deleted audit's id from registry rows it contributed to.

    Page urls are retained — a deleted audit may share pages with retained
    audits of the same component. Documented approximation: ``pages``
    is a cumulative "pages ever observed" set.
    """
    fingerprints = {f.component_fingerprint for f in bundle.findings}
    for fingerprint in fingerprints:
        existing = store.get_component_registry_entry(bundle.org_id, fingerprint)
        if existing is None or bundle.audit_id not in existing.audit_ids:
            continue
        store.save_component_registry_entry(
            existing.model_copy(
                update={
                    "audit_ids": sorted(
                        a for a in existing.audit_ids if a != bundle.audit_id
                    )
                }
            )
        )


def list_component_registry(
    store: AuditStore,
    org_id: str,
) -> tuple[list[ComponentRegistryEntry], bool]:
    """Return all persisted component-registry rows for an org.

    Backfills from the most recent ``_MAX_AUDITS`` bundles when the table
    is empty for an org that already has audits — deployments upgrading
    from the computed-per-request version migrate transparently on first
    read. Returns ``(entries, capped)`` sorted by ``last_seen_at_utc``
    descending; ``capped`` flags when backfill truncated at the scan
    window (always False once rows are persisted).
    """
    persisted: list[ComponentRegistryEntry] = []
    offset = 0
    while True:
        page = store.list_component_registry_entries(org_id, limit=_PAGE_SIZE, offset=offset)
        persisted.extend(page)
        if len(page) < _PAGE_SIZE:
            break
        offset += _PAGE_SIZE
    if persisted:
        persisted.sort(key=lambda e: e.last_seen_at_utc, reverse=True)
        return persisted, False
    bundles = store.list_for_org(org_id, limit=_MAX_AUDITS)
    if not bundles:
        return [], False
    aggregates = _aggregate_bundle_components(bundles)
    entries = [
        ComponentRegistryEntry(
            org_id=org_id,
            component_fingerprint=fp,
            rule_ids=sorted(agg["rule_ids"]),
            audit_ids=sorted(agg["audits"]),
            pages=sorted(agg["pages"]),
            last_seen_at_utc=agg["last_seen"],
        )
        for fp, agg in aggregates.items()
    ]
    for entry in entries:
        store.save_component_registry_entry(entry)
    entries.sort(key=lambda e: e.last_seen_at_utc, reverse=True)
    return entries, len(bundles) >= _MAX_AUDITS


def compute_playbook_outcome_stats(
    store: AuditStore,
    org_id: str,
    *,
    limit: int = 1000,
) -> tuple[dict[str, int], float | None, int]:
    """Aggregate playbook outcome counts and holds rate for one org."""
    outcomes = store.list_playbook_outcomes(org_id, limit=limit)
    by_status: dict[str, int] = {}
    for outcome in outcomes:
        by_status[outcome.status] = by_status.get(outcome.status, 0) + 1
    resolved = by_status.get("verified_fixed", 0) + by_status.get("recurred", 0)
    holds_rate = (
        by_status.get("verified_fixed", 0) / resolved if resolved > 0 else None
    )
    return by_status, holds_rate, len(outcomes)


def _collect_org_audits(
    store: AuditStore, org_id: str
) -> tuple[list[AuditBundle], bool]:
    """Collect audit bundles for org_id, paginating up to _MAX_AUDITS.

    Returns ``(bundles, capped)`` where ``capped`` mirrors the API
    endpoints' semantics: true when the scan window truncated.
    """
    bundles: list[AuditBundle] = []
    scanned = 0
    capped = False
    offset = 0
    while scanned < _MAX_AUDITS:
        page = store.list_for_org(
            org_id,
            limit=min(_PAGE_SIZE, _MAX_AUDITS - scanned),
            offset=offset,
        )
        if not page:
            break
        scanned += len(page)
        bundles.extend(page)
        if len(page) < _PAGE_SIZE:
            break
        offset += _PAGE_SIZE
        if scanned >= _MAX_AUDITS:
            capped = True
    return bundles, capped
