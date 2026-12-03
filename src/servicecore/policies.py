"""Org-scoped policy verification: evaluation of audit findings against versioned
policy packs (ADR-003).

``Policy`` rows are org-authored assertion sets; ``PolicyEvaluation`` rows are
append-only, derived verdicts anchored to an audit bundle. Evaluation runs over
immutable ``FindingEvidence`` only — review status is deliberately excluded so
verdicts stay attributable to the signed evidence. ``blocks_export`` is
schema-reserved but not enforced in v1.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from servicecore.schemas import (
    AuditBundle,
    Policy,
    PolicyClauseResult,
    PolicyClauseStatus,
    PolicyEvaluation,
    PolicyEvaluationStatus,
    SeverityLevel,
)
from servicecore.synthesizer import WCAG_AODA_MAP

if TYPE_CHECKING:
    from servicecore.store import AuditStore

__all__ = [
    "KNOWN_RULE_IDS",
    "SEVERITY_RANK",
    "evaluate_org_policies",
    "evaluate_policy_for_audit",
    "known_rule_ids",
    "new_evaluation_id",
    "new_policy_id",
]

SEVERITY_RANK: dict[SeverityLevel, int] = {
    "minor": 0,
    "moderate": 1,
    "serious": 2,
    "critical": 3,
}

# Rule IDs the deterministic scanners can emit (axe-core + pypdf rules that
# carry a WCAG/AODA mapping). Wildcard clauses (rule_id=None) cover the rest.
KNOWN_RULE_IDS: frozenset[str] = frozenset(WCAG_AODA_MAP)

_REEVALUATION_WINDOW = 50


def known_rule_ids() -> frozenset[str]:
    """Return the set of detection rule_ids policies may reference."""
    return KNOWN_RULE_IDS


def new_policy_id() -> str:
    return f"pol_{uuid.uuid4().hex[:12]}"


def new_evaluation_id() -> str:
    return f"pole_{uuid.uuid4().hex[:12]}"


def evaluate_policy_for_audit(
    policy: Policy,
    bundle: AuditBundle,
    *,
    monitor_id: str | None = None,
    now: datetime | None = None,
) -> PolicyEvaluation:
    """Evaluate one policy against an audit bundle's immutable findings.

    Each clause fails when a matching finding's severity ranks worse than
    ``max_open_severity``. Evaluation status is ``fail`` when any required
    clause fails, ``warn`` when only informational (``required=False``)
    clauses trip, else ``pass``.
    """
    evaluated_at = now if now is not None else datetime.now(UTC)
    clause_results: list[PolicyClauseResult] = []
    any_required_fail = False
    any_informational_fail = False
    for clause in policy.rules:
        matched = [
            f
            for f in bundle.findings
            if clause.rule_id is None or f.rule_id == clause.rule_id
        ]
        worst: SeverityLevel | None = None
        violated = False
        threshold_rank = SEVERITY_RANK[clause.max_open_severity]
        for finding in matched:
            rank = SEVERITY_RANK[finding.severity]
            if worst is None or rank > SEVERITY_RANK[worst]:
                worst = finding.severity
            if rank > threshold_rank:
                violated = True
        clause_status: PolicyClauseStatus = "fail" if violated else "pass"
        if violated:
            if clause.required:
                any_required_fail = True
            else:
                any_informational_fail = True
        clause_results.append(
            PolicyClauseResult(
                rule_id=clause.rule_id,
                max_open_severity=clause.max_open_severity,
                required=clause.required,
                matched_findings=len(matched),
                worst_severity=worst,
                status=clause_status,
            )
        )
    status: PolicyEvaluationStatus = (
        "fail" if any_required_fail else ("warn" if any_informational_fail else "pass")
    )
    return PolicyEvaluation(
        evaluation_id=new_evaluation_id(),
        org_id=policy.org_id,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        audit_id=bundle.audit_id,
        monitor_id=monitor_id,
        status=status,
        clause_results=clause_results,
        evaluated_at_utc=evaluated_at,
    )


def evaluate_org_policies(
    store: AuditStore,
    bundle: AuditBundle,
    *,
    monitor_id: str | None = None,
    now: datetime | None = None,
) -> list[PolicyEvaluation]:
    """Evaluate every enabled org policy against a freshly persisted bundle.

    Called at audit ingest (API create + monitor runs). Persists one
    ``PolicyEvaluation`` per enabled policy; returns the saved rows.
    """
    evaluations: list[PolicyEvaluation] = []
    for policy in store.list_policies_for_org(bundle.org_id, limit=200):
        if not policy.enabled:
            continue
        evaluation = evaluate_policy_for_audit(
            policy, bundle, monitor_id=monitor_id, now=now
        )
        store.save_policy_evaluation(evaluation)
        evaluations.append(evaluation)
    return evaluations


def reevaluate_org_policy(
    store: AuditStore,
    policy: Policy,
    *,
    limit: int = _REEVALUATION_WINDOW,
) -> list[PolicyEvaluation]:
    """Re-evaluate one policy against the org's most recent audit bundles.

    Used after a policy edit bumps ``version`` so verdict history stays
    attributable per version. Bounded to ``limit`` most recent bundles.
    """
    evaluations: list[PolicyEvaluation] = []
    bundles = store.list_for_org(policy.org_id, limit=limit)
    for bundle in bundles:
        if not bundle.findings and not policy.rules:
            continue
        evaluation = evaluate_policy_for_audit(policy, bundle)
        store.save_policy_evaluation(evaluation)
        evaluations.append(evaluation)
    return evaluations
