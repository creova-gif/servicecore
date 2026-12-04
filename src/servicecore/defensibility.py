"""Org-scoped defensibility report for the Service Operational Intelligence layer.

Composes the shared ops aggregations (``ops.py``) with policy-verification,
playbook-outcome, and integration-coverage signals plus the packaged golden-set
benchmark scorecard into a single exportable document. ``GET /defensibility``
returns the structured model; ``GET /defensibility/markdown`` renders the same
data as a branded markdown report.
"""

from __future__ import annotations

from datetime import UTC, datetime
from functools import lru_cache

from pydantic import BaseModel, Field

from servicecore import ops
from servicecore.benchmark import (
    SMB_BENCHMARK_CORPUS,
    run_smb_benchmark,
)
from servicecore.exporter import report_version
from servicecore.playbooks import effective_playbooks
from servicecore.store import AuditStore
from servicecore.synthesizer import ClaudeSynthesizer

_POLICY_EVAL_LIMIT = 1000
_LIST_LIMIT = 500


class BenchmarkScorecard(BaseModel):
    """Golden-set benchmark result embedded in the defensibility report."""

    corpus: str
    sites_evaluated: int = Field(ge=0)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    unverified_claims: int = Field(ge=0)
    duration_ms: int = Field(ge=0)
    gate_passed: bool


class DefensibilityReport(BaseModel):
    """Evidence-backed summary of accumulated service knowledge and validation."""

    org_id: str = Field(min_length=1)
    window_days: int = Field(ge=1)
    generated_at_utc: datetime
    report_version: str
    # Knowledge depth
    audits_scanned: int = Field(ge=0)
    rules_tracked: int = Field(ge=0)
    components_tracked: int = Field(ge=0)
    audits_in_window: int = Field(ge=0)
    signed_audits_in_window: int = Field(ge=0)
    findings_in_window: int = Field(ge=0)
    # Operational reliability
    monitor_runs: int = Field(ge=0)
    monitor_success_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    median_hours_to_resolution: float | None = Field(default=None, ge=0.0)
    total_new_regressions: int = Field(ge=0)
    total_fixed: int = Field(ge=0)
    # Policy verification
    policies_total: int = Field(ge=0)
    policies_enabled: int = Field(ge=0)
    policy_evaluations: int = Field(ge=0)
    policy_verdicts: dict[str, int] = Field(default_factory=dict)
    # Remediation outcomes
    playbooks_total: int = Field(ge=0)
    playbook_outcomes_by_status: dict[str, int] = Field(default_factory=dict)
    playbook_holds_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    # Integration coverage
    monitors_total: int = Field(ge=0)
    monitors_with_webhook: int = Field(ge=0)
    # Validation
    benchmark: BenchmarkScorecard
    capped: bool


@lru_cache(maxsize=1)
def _benchmark_scorecard() -> BenchmarkScorecard:
    """Run the golden-set benchmark once per process with deterministic synthesis.

    ``deterministic_only`` guarantees no LLM calls happen on the request path;
    the scorecard is a product-level constant for a given build.
    """
    result = run_smb_benchmark(
        synthesizer=ClaudeSynthesizer(deterministic_only=True)
    )
    return BenchmarkScorecard(
        corpus=SMB_BENCHMARK_CORPUS,
        sites_evaluated=result.sites_evaluated,
        precision=result.precision,
        recall=result.recall,
        unverified_claims=result.unverified_claims,
        duration_ms=result.total_duration_ms,
        gate_passed=(
            result.precision == 1.0
            and result.recall == 1.0
            and result.unverified_claims == 0
        ),
    )


def build_org_defensibility(
    store: AuditStore,
    org_id: str,
    *,
    days: int,
    now: datetime | None = None,
) -> DefensibilityReport:
    """Compose the org defensibility report for the trailing ``days`` window."""
    now = now or datetime.now(UTC)

    snapshot = ops.compute_ops_snapshot(store, org_id, days=days, now=now)
    knowledge = ops.compute_rule_knowledge(store, org_id)
    components, components_capped = ops.compute_component_registry(
        store, org_id
    )
    monitor_window = ops.collect_monitor_runs(store, org_id)
    policies = store.list_policies_for_org(org_id, limit=_LIST_LIMIT)
    evaluations = store.list_policy_evaluations(
        org_id, limit=_POLICY_EVAL_LIMIT
    )
    verdicts: dict[str, int] = {}
    for evaluation in evaluations:
        verdicts[evaluation.status] = verdicts.get(evaluation.status, 0) + 1
    outcomes_by_status, holds_rate, _ = ops.compute_playbook_outcome_stats(
        store, org_id
    )
    playbooks = effective_playbooks(store, org_id, limit=_LIST_LIMIT)

    return DefensibilityReport(
        org_id=org_id,
        window_days=days,
        generated_at_utc=now,
        report_version=report_version(),
        audits_scanned=knowledge.audits_scanned,
        rules_tracked=len({r.rule_id for r in knowledge.rules}),
        components_tracked=len(components),
        audits_in_window=snapshot.audits_created,
        signed_audits_in_window=snapshot.signed_audits,
        findings_in_window=snapshot.total_findings,
        monitor_runs=snapshot.runs_in_window,
        monitor_success_rate=snapshot.success_rate,
        median_hours_to_resolution=snapshot.median_hours_to_resolution,
        total_new_regressions=snapshot.total_new_regressions,
        total_fixed=snapshot.total_fixed,
        policies_total=len(policies),
        policies_enabled=sum(1 for p in policies if p.enabled),
        policy_evaluations=len(evaluations),
        policy_verdicts=verdicts,
        playbooks_total=len(playbooks),
        playbook_outcomes_by_status=outcomes_by_status,
        playbook_holds_rate=holds_rate,
        monitors_total=len(monitor_window.monitors),
        monitors_with_webhook=sum(
            1 for m in monitor_window.monitors if m.webhook_url is not None
        ),
        benchmark=_benchmark_scorecard(),
        capped=(
            snapshot.audits_capped
            or snapshot.monitors_capped
            or knowledge.capped
            or monitor_window.capped
            or components_capped
            or len(evaluations) >= _POLICY_EVAL_LIMIT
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


def _fmt_ts(value: datetime | None) -> str:
    if value is None:
        return "—"
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def render_defensibility_markdown(report: DefensibilityReport) -> str:
    """Render the defensibility report as a branded markdown document."""
    benchmark = report.benchmark
    lines: list[str] = [
        "# ServiceCore Defensibility Report",
        "",
        f"- **Org:** `{report.org_id}`",
        f"- **Window:** last {report.window_days} days",
        f"- **Generated:** {_fmt_ts(report.generated_at_utc)}",
        f"- **Report version:** v{report.report_version}",
        "",
        "## Scope & Method",
        "",
        "Composed from durable audit bundles, monitor run records, service-knowledge aggregates, component registry, policy evaluations, playbook outcomes, and the packaged golden-set benchmark. Automated detections — not a certification.",
        "",
        "## Knowledge Depth",
        "",
        f"- Audits scanned (all-time): **{report.audits_scanned}**",
        f"- Distinct detection rules tracked: **{report.rules_tracked}**",
        f"- Components under observation: **{report.components_tracked}**",
        f"- Audits in window: **{report.audits_in_window}** ({report.signed_audits_in_window} with signed evidence)",
        f"- Findings in window: **{report.findings_in_window}**",
        "",
        "## Operational Reliability",
        "",
        f"- Monitor runs: **{report.monitor_runs}** (success rate {_fmt_pct(report.monitor_success_rate)})",
        f"- Regressions detected: **{report.total_new_regressions}** · fixed: **{report.total_fixed}**",
        f"- Median time to resolution: **{_fmt_hours(report.median_hours_to_resolution)}**",
        "",
        "## Policy Verification",
        "",
        f"- Policies: **{report.policies_enabled}** enabled / {report.policies_total} total",
        f"- Evaluations recorded: **{report.policy_evaluations}**",
    ]
    if report.policy_verdicts:
        verdict_parts = ", ".join(
            f"{status}: {count}"
            for status, count in sorted(report.policy_verdicts.items())
        )
        lines.append(f"- Verdicts — {verdict_parts}")
    else:
        lines.append("- No policy evaluations recorded yet.")
    lines.extend(
        [
            "",
            "## Remediation Outcomes",
            "",
            f"- Effective playbooks: **{report.playbooks_total}** (builtin library + org-authored)",
        ]
    )
    if report.playbook_outcomes_by_status:
        status_parts = ", ".join(
            f"{status}: {count}"
            for status, count in sorted(
                report.playbook_outcomes_by_status.items()
            )
        )
        lines.append(f"- Outcomes — {status_parts}")
        lines.append(f"- Holds rate: **{_fmt_pct(report.playbook_holds_rate)}**")
    else:
        lines.append("- No playbook outcomes recorded yet.")
    lines.extend(
        [
            "",
            "## Integration Coverage",
            "",
            f"- Monitors: **{report.monitors_total}** ({report.monitors_with_webhook} with alert webhooks)",
            "- Available surfaces: SARIF export, GitHub issue publish, signed webhook alerts, continuous monitoring, policy verification",
            "",
            "## Validation",
            "",
            f"- Benchmark corpus: `{benchmark.corpus}` ({benchmark.sites_evaluated} sites)",
            f"- Precision: **{benchmark.precision:.3f}** · Recall: **{benchmark.recall:.3f}** · Unverified claims: **{benchmark.unverified_claims}**",
            f"- Benchmark gate: **{'PASS' if benchmark.gate_passed else 'FAIL'}**",
        ]
    )
    if report.capped:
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
            "- Knowledge aggregates cover a bounded audit window; `capped` flags truncation.",
            "- Policy verdicts evaluate immutable finding evidence only; review status is excluded by design.",
            "- Benchmark scores measure the deterministic scanner/synthesizer path on a fixed corpus, not live-site coverage.",
            "- Automated findings — not a certification of compliance.",
            "",
            "---",
            f"*ServiceCore v{report.report_version} — generated {_fmt_ts(report.generated_at_utc)}*",
        ]
    )
    return "\n".join(lines) + "\n"
