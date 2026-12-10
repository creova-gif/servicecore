from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

__all__ = [
    "SEVERITY_GLYPHS",
    "AlertOutcome",
    "AuditBundle",
    "AuditEvent",
    "AuditSummary",
    "AuditTelemetry",
    "CorruptPdfError",
    "CrawlGraph",
    "DiffItem",
    "DiffReport",
    "DiffStatus",
    "EncryptedPdfError",
    "EvidenceMismatchError",
    "FindingEvidence",
    "FindingReview",
    "GraphEdge",
    "GraphEdgeKind",
    "GraphNode",
    "GraphNodeKind",
    "MonitorRunRecord",
    "MonitorRunResult",
    "MonitorSchedule",
    "PatchKind",
    "Playbook",
    "PlaybookOutcome",
    "PlaybookOutcomeStatus",
    "PlaybookSource",
    "Policy",
    "PolicyClauseResult",
    "PolicyClauseStatus",
    "PolicyEvaluation",
    "PolicyEvaluationStatus",
    "PolicyRule",
    "RemediationPatch",
    "ReviewStatus",
    "RunOutcome",
    "SSRFBlockedError",
    "ScannerBlockedError",
    "ScannerError",
    "ScannerSource",
    "ScannerTimeoutError",
    "SeverityLevel",
    "UnsignedFindingError",
]

ScannerSource = Literal["axe-core", "pypdf"]
SeverityLevel = Literal["critical", "serious", "moderate", "minor"]
SEVERITY_GLYPHS: dict[SeverityLevel, str] = {
    "critical": "◆",
    "serious": "▲",
    "moderate": "■",
    "minor": "◇",
}
PatchKind = Literal["html_diff", "pdf_tag_action"]
ReviewStatus = Literal["PENDING", "APPROVED", "REJECTED", "EDITED"]
DiffStatus = Literal["NEW_REGRESSION", "FIXED", "PERSISTENT"]
RunOutcome = Literal["success", "failed"]
AlertOutcome = Literal["none", "delivered", "delivered_unsigned", "failed"]


class ScannerError(Exception):
    """Base error for deterministic scanner failures."""


class SSRFBlockedError(ScannerError):
    """Raised when a target URL or redirect resolves to a disallowed scheme or non-global IP."""


class ScannerBlockedError(ScannerError):
    """Raised when a target returns HTTP 403/429/503 or a bot-challenge page."""


class ScannerTimeoutError(ScannerError):
    """Raised when a browser or network scan exceeds its bounded timeout."""


class EncryptedPdfError(ScannerError):
    """Raised when a PDF remains encrypted after empty-password decryption attempt."""


class CorruptPdfError(ScannerError):
    """Raised when a PDF fails magic-byte validation or structure parsing."""


class EvidenceMismatchError(ValueError):
    """Raised when an AI-synthesized patch references an unverified rule or selector."""


class UnsignedFindingError(RuntimeError):
    """Raised when certified export is attempted while any non-rejected finding is unsigned."""


class FindingEvidence(BaseModel):
    """Deterministic, immutable finding captured by axe-core or pypdf."""

    finding_id: str = Field(min_length=1)
    source: ScannerSource
    rule_id: str = Field(min_length=1)
    severity: SeverityLevel = "serious"
    wcag_criterion: str = Field(min_length=1)
    aoda_section: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    target_selector: str = Field(min_length=1)
    raw_snippet: str
    component_fingerprint: str = Field(min_length=1)
    raw_scanner_sha256: str = Field(min_length=64, max_length=64)
    description: str = ""


class RemediationPatch(BaseModel):
    """Structured remediation bound to a verified FindingEvidence record."""

    finding_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    target_selector: str = Field(min_length=1)
    patch_kind: PatchKind
    before_snippet: str | None = None
    after_snippet: str | None = None
    pdf_remediation_steps: list[str] = Field(default_factory=list)
    wcag_criterion: str = Field(min_length=1)
    aoda_section: str = Field(min_length=1)
    component_fingerprint: str = Field(min_length=1)
    synthesized_by: Literal["claude", "deterministic_template", "human_edit"] = "claude"

    @model_validator(mode="after")
    def _validate_patch_payload(self) -> RemediationPatch:
        if self.patch_kind == "html_diff":
            if not self.before_snippet or not self.after_snippet:
                raise ValueError("html_diff patches require non-empty before_snippet and after_snippet")
        elif not self.pdf_remediation_steps:
            raise ValueError("pdf_tag_action patches require at least one remediation step")
        return self


class FindingReview(BaseModel):
    """Human sign-off state for a single deduplicated finding."""

    finding_id: str = Field(min_length=1)
    status: ReviewStatus = "PENDING"
    rejection_reason: str | None = None
    reviewer_id: str | None = None
    signed_at_utc: datetime | None = None

    @model_validator(mode="after")
    def _validate_signoff(self) -> FindingReview:
        if self.status in ("APPROVED", "EDITED") and (not self.reviewer_id or self.signed_at_utc is None):
            raise ValueError(f"{self.status} finding requires reviewer_id and signed_at_utc")
        if self.status == "REJECTED" and not self.rejection_reason:
            raise ValueError("REJECTED finding requires rejection_reason")
        return self


class AuditTelemetry(BaseModel):
    """Deterministic cost & gross-margin telemetry per audit run (EXP-04)."""

    scan_duration_ms: int = Field(ge=0)
    llm_input_tokens: int = Field(ge=0, default=0)
    llm_output_tokens: int = Field(ge=0, default=0)
    llm_cost_usd: float = Field(ge=0.0, default=0.0)
    audit_price_usd: float = Field(gt=0.0, default=1500.0)
    estimated_gross_margin_pct: float = 100.0


class AuditBundle(BaseModel):
    """Canonical signed audit artifact exported as JSON and certified PDF."""

    audit_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1, default="local")
    target_url: str = Field(min_length=1)
    created_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    findings: list[FindingEvidence] = Field(default_factory=list)
    patches: list[RemediationPatch] = Field(default_factory=list)
    reviews: list[FindingReview] = Field(default_factory=list)
    reviewer_id: str | None = None
    signed_at_utc: datetime | None = None
    evidence_digest: str | None = None
    telemetry: AuditTelemetry | None = None


class DiffItem(BaseModel):
    """Single component-level regression/resolution item between two snapshots."""

    component_fingerprint: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    status: DiffStatus
    target_selector: str = Field(min_length=1)
    target_url: str = Field(min_length=1)


class DiffReport(BaseModel):
    """Baseline vs. current audit diff summary for $299/mo monitoring (EXP-03)."""

    baseline_audit_id: str = Field(min_length=1)
    current_audit_id: str = Field(min_length=1)
    new_regressions: list[DiffItem] = Field(default_factory=list)
    fixed: list[DiffItem] = Field(default_factory=list)
    persistent: list[DiffItem] = Field(default_factory=list)


class MonitorSchedule(BaseModel):
    """Recurring compliance monitoring schedule configuration and state."""

    monitor_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    cadence_hours: int = Field(default=24, ge=1, le=720)
    crawl: bool = False
    max_pages: int = Field(default=5, ge=1, le=20)
    max_pdfs: int = Field(default=5, ge=0, le=20)
    baseline_audit_id: str | None = None
    last_run_at_utc: datetime | None = None
    enabled: bool = True
    webhook_url: str | None = None
    webhook_secret_ref: str | None = Field(default=None, pattern=r"^[A-Z0-9_]+$")


class MonitorRunRecord(BaseModel):
    """Durable record of a single monitor execution, including failures and alert outcome."""

    run_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    monitor_id: str = Field(min_length=1)
    run_at_utc: datetime
    run_outcome: RunOutcome
    audit_id: str | None = None
    alert_outcome: AlertOutcome = "none"
    pruned: bool = False
    error_detail: str | None = None
    new_regressions_count: int | None = Field(default=None, ge=0)
    fixed_count: int | None = Field(default=None, ge=0)


class MonitorRunResult(BaseModel):
    """Result of executing a scheduled monitor run, with optional baseline diff."""

    monitor: MonitorSchedule
    audit: AuditBundle | None = None
    diff: DiffReport | None = None
    run_record: MonitorRunRecord | None = None
    error: str | None = None


class AuditSummary(BaseModel):
    """Executive summary of an AuditBundle's findings, review sign-off state, and telemetry."""

    audit_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    created_at_utc: datetime
    total_findings: int = Field(ge=0)
    pending_count: int = Field(ge=0)
    approved_count: int = Field(ge=0)
    edited_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    critical_count: int = Field(ge=0)
    serious_count: int = Field(ge=0)
    signed: bool
    evidence_digest: str | None = None
    llm_cost_usd: float | None = None
    estimated_gross_margin_pct: float | None = None


class AuditEvent(BaseModel):
    """Immutable compliance audit trail event for an audit lifecycle action."""

    event_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    audit_id: str = Field(min_length=1)
    actor_sub: str = Field(min_length=1)
    action: str = Field(min_length=1)
    detail: str
    created_at_utc: datetime


PlaybookSource = Literal["builtin", "org"]
PlaybookOutcomeStatus = Literal["applied", "verified_fixed", "recurred", "dismissed"]
PolicyEvaluationStatus = Literal["pass", "warn", "fail"]
PolicyClauseStatus = Literal["pass", "fail"]


class Playbook(BaseModel):
    """Versioned, org-scoped remediation guide bound to a detection rule (ADR-002)."""

    playbook_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    summary: str = ""
    steps: list[str] = Field(default_factory=list)
    patch_kind_hint: PatchKind | None = None
    wcag_criterion: str = ""
    aoda_section: str = ""
    source: PlaybookSource = "org"
    version: int = Field(default=1, ge=1)
    enabled: bool = True
    created_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PlaybookOutcome(BaseModel):
    """Observation linking a playbook application to monitor-derived evidence (ADR-002)."""

    outcome_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    playbook_id: str = Field(min_length=1)
    playbook_version: int = Field(ge=1)
    audit_id: str = Field(min_length=1)
    monitor_id: str | None = None
    component_fingerprint: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    applied_at_utc: datetime
    status: PlaybookOutcomeStatus = "applied"
    evidence_run_id: str | None = None
    resolved_at_utc: datetime | None = None


class PolicyRule(BaseModel):
    """One assertion clause inside a Policy (ADR-003).

    A clause fails when any finding matching ``rule_id`` (or any finding when
    ``rule_id`` is None) has a severity worse than ``max_open_severity``.
    ``required=False`` clauses downgrade a violation to a ``warn`` verdict.
    """

    rule_id: str | None = None
    max_open_severity: SeverityLevel
    required: bool = True
    blocks_export: bool = False


class Policy(BaseModel):
    """Versioned, org-scoped named assertion set evaluated over audit findings (ADR-003)."""

    policy_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    version: int = Field(default=1, ge=1)
    enabled: bool = True
    is_default: bool = False
    rules: list[PolicyRule] = Field(default_factory=list)
    created_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PolicyClauseResult(BaseModel):
    """Per-clause verdict inside a PolicyEvaluation."""

    rule_id: str | None
    max_open_severity: SeverityLevel
    required: bool
    matched_findings: int = Field(ge=0)
    worst_severity: SeverityLevel | None = None
    status: PolicyClauseStatus = "pass"


class PolicyEvaluation(BaseModel):
    """Append-only, derived policy verdict anchored to an audit (ADR-003)."""

    evaluation_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    policy_id: str = Field(min_length=1)
    policy_version: int = Field(ge=1)
    audit_id: str = Field(min_length=1)
    monitor_id: str | None = None
    status: PolicyEvaluationStatus = "pass"
    clause_results: list[PolicyClauseResult] = Field(default_factory=list)
    evaluated_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))


GraphNodeKind = Literal["html_page", "pdf"]
GraphEdgeKind = Literal["html_link", "pdf_link"]


class GraphNode(BaseModel):
    """A discovered URL in an audit's crawl graph (ADR-004)."""

    url: str = Field(min_length=1)
    kind: GraphNodeKind
    scanned: bool = True


class GraphEdge(BaseModel):
    """An observed link between two crawl-graph nodes."""

    source_url: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    kind: GraphEdgeKind


class CrawlGraph(BaseModel):
    """Per-audit crawl topology: discovered nodes and observed edges (ADR-004).

    Operational metadata persisted beside — not inside — the signed
    ``AuditBundle``. ``scanned=False`` nodes mark frontier URLs cut off by
    crawl bounds, making coverage truncation visible.
    """

    audit_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    root_url: str = Field(min_length=1)
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    crawled_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))


class IssuedApiToken(BaseModel):
    """Metadata for an operator-issued bearer token.

    The token string itself is never persisted — only its ``jti`` claim,
    tenant binding, and lifecycle timestamps, so tokens can be listed and
    revoked without storing credentials.
    """

    jti: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    created_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at_utc: datetime | None = None
    revoked_at_utc: datetime | None = None


class ComponentRegistryEntry(BaseModel):
    """Persisted cross-audit component-fingerprint record (ADR-004).

    Accumulated in the ``component_registry`` store table on audit ingest —
    full-history companion to the read-model ``ComponentRegistryEntryData``.
    Sets are stored as sorted lists of distinct ids/urls.
    """

    org_id: str = Field(min_length=1)
    component_fingerprint: str = Field(min_length=1)
    rule_ids: list[str] = Field(default_factory=list)
    audit_ids: list[str] = Field(default_factory=list)
    pages: list[str] = Field(default_factory=list)
    last_seen_at_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
