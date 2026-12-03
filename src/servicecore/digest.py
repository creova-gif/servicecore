"""Org-scoped executive digest for the Service Operational Intelligence layer.

Composes the shared ops aggregations (``ops.py``) plus incident history and
playbook outcome stats into a single executive-summary document. ``GET
/digest`` returns the structured model; ``GET /digest/markdown`` renders the
same data as a branded markdown report (p17 report identity: scope & method,
limitations, version stamp, disclaimer footer).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field

from servicecore import ops
from servicecore.exporter import report_version
from servicecore.incidents import IncidentRecord, derive_incidents
from servicecore.store import AuditStore

_DIGEST_TOP_RULES = 5
_INCIDENT_LIMIT = 500


class DigestReport(BaseModel):
    """Executive summary of org operational health over a window."""

    org_id: str = Field(min_length=1)
    window_days: int = Field(ge=1)
    generated_at_utc: datetime
    report_version: str
    audits_created: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    pending_findings: int = Field(ge=0)
    review_completion_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    mean_scan_duration_ms: float | None = Field(default=None, ge=0.0)
    total_llm_cost_usd: float = Field(ge=0.0)
    cost_per_audit_usd: float | None = Field(default=None, ge=0.0)
    monitor_runs: int = Field(ge=0)
    monitor_success_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    total_new_regressions: int = Field(ge=0)
    total_fixed: int = Field(ge=0)
    median_hours_to_resolution: float | None = Field(default=None, ge=0.0)
    unresolved_regressions: int = Field(ge=0)
    incidents_open: int = Field(ge=0)
    incidents_resolved: int = Field(ge=0)
    incidents: list[IncidentRecord] = Field(default_factory=list)
    top_rules: list[ops.RuleKnowledgeEntryData] = Field(default_factory=list)
    playbook_outcomes_by_status: dict[str, int] = Field(default_factory=dict)
    playbook_holds_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    capped: bool


def build_org_digest(
    store: AuditStore,
    org_id: str,
    *,
    days: int,
    now: datetime | None = None,
) -> DigestReport:
    """Compose the org executive digest for the trailing ``days`` window."""
    now = now or datetime.now(UTC)
    cutoff = now - timedelta(days=days)

    snapshot = ops.compute_ops_snapshot(store, org_id, days=days, now=now)
    knowledge = ops.compute_rule_knowledge(store, org_id)
    monitor_window = ops.collect_monitor_runs(store, org_id)
    incidents = derive_incidents(
        monitor_window.monitors, monitor_window.runs_by_monitor, now=now
    )
    window_incidents = [
        incident
        for incident in incidents
        if incident.status == "open" or incident.opened_at_utc >= cutoff
    ][: _INCIDENT_LIMIT]
    by_status, holds_rate, _total = ops.compute_playbook_outcome_stats(
        store, org_id
    )

    top_rules = sorted(
        knowledge.rules, key=lambda r: r.total_findings, reverse=True
    )[:_DIGEST_TOP_RULES]

    return DigestReport(
        org_id=org_id,
        window_days=days,
        generated_at_utc=now,
        report_version=report_version(),
        audits_created=snapshot.audits_created,
        total_findings=snapshot.total_findings,
        pending_findings=snapshot.pending_findings,
        review_completion_rate=snapshot.review_completion_rate,
        mean_scan_duration_ms=snapshot.mean_scan_duration_ms,
        total_llm_cost_usd=snapshot.total_llm_cost_usd,
        cost_per_audit_usd=snapshot.cost_per_audit_usd,
        monitor_runs=snapshot.runs_in_window,
        monitor_success_rate=snapshot.success_rate,
        total_new_regressions=snapshot.total_new_regressions,
        total_fixed=snapshot.total_fixed,
        median_hours_to_resolution=snapshot.median_hours_to_resolution,
        unresolved_regressions=snapshot.unresolved_regressions,
        incidents_open=sum(1 for i in window_incidents if i.status == "open"),
        incidents_resolved=sum(
            1 for i in window_incidents if i.status == "resolved"
        ),
        incidents=window_incidents,
        top_rules=top_rules,
        playbook_outcomes_by_status=by_status,
        playbook_holds_rate=holds_rate,
        capped=(
            snapshot.audits_capped
            or snapshot.monitors_capped
            or knowledge.capped
            or monitor_window.capped
            or len(incidents) > _INCIDENT_LIMIT
        ),
    )


def _fmt_pct(value: float | None) -> str:
    return f"{value * 100:.1f}%" if value is not None else "—"


def _fmt_hours(value: float | None) -> str:
    if value is None:
        return "—"
    if value >= 48:
        return f"{value / 24:.1f}d"
    return f"{value:.1f}h"


def _fmt_usd(value: float | None) -> str:
    if value is None:
        return "—"
    return f"${value:.4f}" if value < 1 else f"${value:.2f}"


def _fmt_ts(value: datetime | None) -> str:
    if value is None:
        return "—"
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def render_digest_markdown(digest: DigestReport) -> str:
    """Render the digest as a branded markdown executive summary."""
    lines: list[str] = [
        "# ServiceCore Operational Digest",
        "",
        f"- **Org:** `{digest.org_id}`",
        f"- **Window:** last {digest.window_days} days",
        f"- **Generated:** {_fmt_ts(digest.generated_at_utc)}",
        f"- **Report version:** v{digest.report_version}",
        "",
        "## Scope & Method",
        "",
        "Aggregated from durable audit bundles, monitor run records, derived incident episodes, service-knowledge rule aggregates, and playbook outcome records. Automated detections — not a certification.",
        "",
        "## Audit Operations",
        "",
        f"- Audits: **{digest.audits_created}**",
        f"- Findings: **{digest.total_findings}** ({digest.pending_findings} pending review)",
        f"- Review completion: **{_fmt_pct(digest.review_completion_rate)}**",
        f"- Mean scan duration: **{digest.mean_scan_duration_ms or 0:.0f}ms**",
        f"- LLM cost: **{_fmt_usd(digest.total_llm_cost_usd)}** (cost/audit {_fmt_usd(digest.cost_per_audit_usd)})",
        "",
        "## Monitor Reliability",
        "",
        f"- Runs: **{digest.monitor_runs}** (success rate {_fmt_pct(digest.monitor_success_rate)})",
        f"- Regressions detected: **{digest.total_new_regressions}** · fixed: **{digest.total_fixed}**",
        f"- Median time to resolution: **{_fmt_hours(digest.median_hours_to_resolution)}**",
        f"- Unresolved regression episodes: **{digest.unresolved_regressions}**",
        "",
        "## Incident History",
        "",
        f"- Open incidents: **{digest.incidents_open}** · resolved in window: **{digest.incidents_resolved}**",
    ]
    if digest.incidents:
        lines.append("")
        lines.append("| Status | Target | Opened | Regressions | Fixed |")
        lines.append("| --- | --- | --- | --- | --- |")
        for incident in digest.incidents[:10]:
            lines.append(
                f"| {incident.status} | `{incident.target_url}` | "
                f"{_fmt_ts(incident.opened_at_utc)} | "
                f"{incident.new_regressions} | {incident.fixed_count} |"
            )
        if len(digest.incidents) > 10:
            lines.append(f"| … | +{len(digest.incidents) - 10} more | | | |")
    lines.extend(
        [
            "",
            "## Service Knowledge — Top Rules",
            "",
        ]
    )
    if digest.top_rules:
        lines.append("| Rule | Severity | Findings | Audits | Last seen |")
        lines.append("| --- | --- | --- | --- | --- |")
        for rule in digest.top_rules:
            lines.append(
                f"| `{rule.rule_id}` | {rule.severity} | "
                f"{rule.total_findings} | {rule.audits_affected} | "
                f"{_fmt_ts(rule.last_seen_at_utc)} |"
            )
    else:
        lines.append("No rule knowledge yet.")
    lines.extend(
        [
            "",
            "## Playbook Outcomes",
            "",
        ]
    )
    if digest.playbook_outcomes_by_status:
        status_parts = ", ".join(
            f"{status}: {count}"
            for status, count in sorted(
                digest.playbook_outcomes_by_status.items()
            )
        )
        lines.append(f"- Outcomes — {status_parts}")
        lines.append(f"- Holds rate: **{_fmt_pct(digest.playbook_holds_rate)}**")
    else:
        lines.append("No playbook outcomes recorded yet.")
    if digest.capped:
        lines.extend(
            [
                "",
                "> **Note:** one or more aggregation windows were capped; figures are lower bounds.",
            ]
        )
    lines.extend(
        [
            "",
            "## Limitations",
            "",
            "- Metrics are derived from recorded telemetry; audits or runs without telemetry are excluded from cost/duration figures.",
            "- Incident episodes approximate per-finding attribution from run-level diff counts.",
            "- Automated findings — not a certification of compliance.",
            "",
            "---",
            f"*ServiceCore v{digest.report_version} — generated {_fmt_ts(digest.generated_at_utc)}*",
        ]
    )
    return "\n".join(lines) + "\n"
