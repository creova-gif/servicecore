from __future__ import annotations

import hmac
import json
import logging
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, TypedDict
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from servicecore.alerts import DueMonitorsResult, execute_monitor_run, run_due_monitors
from servicecore.auth import (
    _DEV_FALLBACK_SECRET,
    TenantContext,
    get_current_tenant,
    mint_auth_token,
)
from servicecore.auth import (
    CurrentTenant as CurrentTenant,  # noqa: PLC0414
)
from servicecore.auth import (
    SchedulerOrTenant as SchedulerOrTenant,  # noqa: PLC0414
)
from servicecore.auth import (
    SlidingWindowRateLimiter as SlidingWindowRateLimiter,  # noqa: PLC0414
)
from servicecore.auth import (
    _resolve_auth_secret as _resolve_auth_secret,  # noqa: PLC0414
)
from servicecore.auth import (
    _verify_auth_token as _verify_auth_token,  # noqa: PLC0414
)
from servicecore.auth import (
    _verify_stripe_signature as _verify_stripe_signature,  # noqa: PLC0414
)
from servicecore.auth import (
    validate_scheduler_key_env as validate_scheduler_key_env,  # noqa: PLC0414
)
from servicecore.cli import run_audit
from servicecore.defensibility import (
    DefensibilityReport,
    build_org_defensibility,
    render_defensibility_markdown,
)
from servicecore.digest import DigestReport, build_org_digest, render_digest_markdown
from servicecore.exporter import (
    diff_bundles,
    export_csv,
    export_github_issues,
    render_report_html,
    sign_bundle,
    verify_bundle,
)
from servicecore.github_publisher import PublishedIssue, publish_bundle_to_github
from servicecore.incidents import IncidentRecord, derive_incidents
from servicecore.ops import (
    collect_monitor_runs,
    compute_component_registry,
    compute_ops_snapshot,
    compute_rule_knowledge,
    list_component_registry,
    record_audit_components,
    remove_audit_components,
)
from servicecore.playbooks import (
    effective_playbooks,
    new_outcome_id,
    new_playbook_id,
    resolve_playbook,
)
from servicecore.policies import (
    SEVERITY_RANK,
    evaluate_org_policies,
    known_rule_ids,
    new_policy_id,
    reevaluate_org_policy,
)
from servicecore.sarif import export_sarif
from servicecore.scanners import ScannerBackend, validate_public_url
from servicecore.schemas import (
    AuditBundle,
    AuditEvent,
    AuditSummary,
    CrawlGraph,
    DiffReport,
    EvidenceMismatchError,
    FindingReview,
    IssuedApiToken,
    MonitorRunRecord,
    MonitorRunResult,
    MonitorSchedule,
    Playbook,
    PlaybookOutcome,
    PlaybookOutcomeStatus,
    Policy,
    PolicyEvaluation,
    PolicyEvaluationStatus,
    PolicyRule,
    RunOutcome,
    ScannerError,
    SeverityLevel,
    SSRFBlockedError,
    UnsignedFindingError,
)
from servicecore.store import AuditStore, InMemoryAuditStore, SQLiteAuditStore
from servicecore.synthesizer import ClaudeSynthesizer, sanitize_html_snippet, validate_patch_binding

__all__ = [
    "AdminTokenCreateRequest",
    "AdminTokenListResponse",
    "AdminTokenResponse",
    "AuditStore",
    "BulkReviewRequest",
    "CreateAuditRequest",
    "CreateMonitorRequest",
    "DeleteResponse",
    "DevTokenResponse",
    "ExportResponse",
    "HealthcheckResponse",
    "InMemoryAuditStore",
    "IncidentListResponse",
    "MetricsResponse",
    "MonitorHealthResponse",
    "OpsMetricsResponse",
    "PublishGitHubRequest",
    "PublishGitHubResponse",
    "RuleKnowledgeResponse",
    "RunDueMonitorsRequest",
    "SQLiteAuditStore",
    "TenantContext",
    "UpdateFindingReviewRequest",
    "UpdateMonitorRequest",
    "WebhookResponse",
    "create_app",
    "get_current_tenant",
    "mint_auth_token",
]

_DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:3100",
    "http://localhost:3105",
]
_MAX_REQUEST_BODY_BYTES = 1_048_576
_api_logger = logging.getLogger("servicecore.api")


def _record_audit_event(
    store: AuditStore,
    org_id: str,
    audit_id: str,
    actor_sub: str,
    action: str,
    detail: str,
) -> None:
    """Persist an immutable compliance audit event for an audit lifecycle action."""
    store.record_event(
        AuditEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            org_id=org_id,
            audit_id=audit_id,
            actor_sub=actor_sub,
            action=action,
            detail=detail,
            created_at_utc=datetime.now(UTC),
        )
    )


class HealthcheckResponse(BaseModel):
    """Liveness probe response."""

    status: Literal["ok"] = "ok"


class ReadinessResponse(BaseModel):
    """Readiness probe response."""

    status: Literal["ready"] = "ready"


class MetricsResponse(BaseModel):
    """Operational metrics snapshot for observability."""

    total_audits: int = Field(ge=0)
    total_monitors: int = Field(ge=0)
    processed_stripe_events: int = Field(ge=0)
    uptime_seconds: float = Field(ge=0.0)


class CreateAuditRequest(BaseModel):
    """Request body for triggering a new accessibility/compliance audit."""

    target_url: str = Field(min_length=1)
    audit_price_usd: float = Field(gt=0.0, default=1500.0)
    crawl: bool = False
    max_pages: int = Field(default=5, ge=1, le=20)
    max_pdfs: int = Field(default=5, ge=0, le=20)


class CreateMonitorRequest(BaseModel):
    """Request body for creating a recurring monitoring schedule."""

    target_url: str = Field(min_length=1)
    cadence_hours: int = Field(default=24, ge=1, le=720)
    crawl: bool = False
    max_pages: int = Field(default=5, ge=1, le=20)
    max_pdfs: int = Field(default=5, ge=0, le=20)
    webhook_url: str | None = None
    webhook_secret_ref: str | None = Field(default=None, pattern=r"^[A-Z0-9_]+$")


class UpdateMonitorRequest(BaseModel):
    """Request body for updating a monitoring schedule."""

    enabled: bool | None = None
    cadence_hours: int | None = Field(default=None, ge=1, le=720)
    crawl: bool | None = None
    webhook_url: str | None = None
    webhook_secret_ref: str | None = Field(default=None, pattern=r"^[A-Z0-9_]+$")


class DeleteResponse(BaseModel):
    """Response payload for resource deletion."""

    deleted: bool = True


class RunDueMonitorsRequest(BaseModel):
    """Request body for running all due monitors for the authenticated tenant."""

    webhook_url: str | None = None


class UpdateFindingReviewRequest(BaseModel):
    """Request body for human-in-the-loop triage of a single finding."""

    status: Literal["APPROVED", "REJECTED", "EDITED"]
    rejection_reason: str | None = None
    edited_after_snippet: str | None = None


class BulkReviewRequest(BaseModel):
    """Request body for bulk human-in-the-loop triage of audit findings."""

    status: Literal["APPROVED", "REJECTED"]
    finding_ids: list[str] | None = None
    rejection_reason: str | None = None


class ExportResponse(BaseModel):
    """Certified export payload returned after bundle sign-off and digest verification."""

    audit_id: str = Field(min_length=1)
    evidence_digest: str = Field(min_length=64, max_length=64)
    html_report: str
    github_issues_markdown: str


class PublishGitHubRequest(BaseModel):
    """Request body for publishing certified audit findings as GitHub issues."""

    repo: str = Field(min_length=1)
    github_token: str = Field(min_length=1)


class PublishGitHubResponse(BaseModel):
    """Summary of GitHub issues created from a certified audit bundle."""

    audit_id: str = Field(min_length=1)
    issues_created: int = Field(ge=0)
    issues: list[PublishedIssue]


class WebhookResponse(BaseModel):
    """Acknowledgement returned by the Stripe webhook endpoint."""

    status: Literal["processed", "duplicate"]


class DevTokenResponse(BaseModel):
    """Local development bearer token response."""

    token: str = Field(min_length=1)
    org_id: str = Field(min_length=1)


class AdminTokenCreateRequest(BaseModel):
    """Mint a revocable org bearer token (admin-only onboarding)."""

    org_id: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    ttl_seconds: int = Field(default=7776000, ge=60, le=31622400)


class AdminTokenResponse(BaseModel):
    """Minted token — returned exactly once; only metadata is persisted."""

    token: str = Field(min_length=1)
    jti: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    expires_at_utc: datetime


class AdminTokenListResponse(BaseModel):
    """Issued-token metadata for an org (never includes token material)."""

    org_id: str = Field(min_length=1)
    tokens: list[IssuedApiToken] = Field(default_factory=list)


class MonitorHealthEntry(BaseModel):
    """Single monitor run summary inside a health aggregate."""

    run_id: str = Field(min_length=1)
    audit_id: str | None = None
    run_at_utc: datetime
    run_outcome: RunOutcome
    new_regressions_count: int | None = Field(default=None, ge=0)
    fixed_count: int | None = Field(default=None, ge=0)


class MonitorHealthResponse(BaseModel):
    """Aggregated reliability and regression telemetry for one monitor."""

    monitor_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    enabled: bool
    total_runs: int = Field(ge=0)
    successful_runs: int = Field(ge=0)
    failed_runs: int = Field(ge=0)
    success_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    total_new_regressions: int = Field(ge=0)
    total_fixed: int = Field(ge=0)
    last_run_at_utc: datetime | None = None
    last_outcome: RunOutcome | None = None
    recent_runs: list[MonitorHealthEntry] = Field(default_factory=list)


class RuleKnowledgeEntry(BaseModel):
    """Per-rule detection and human-review knowledge aggregated across audits."""

    rule_id: str = Field(min_length=1)
    severity: SeverityLevel
    total_findings: int = Field(ge=0)
    audits_affected: int = Field(ge=0)
    by_review_status: dict[str, int] = Field(default_factory=dict)
    last_seen_at_utc: datetime | None = None


class RuleKnowledgeResponse(BaseModel):
    """Org-scoped service knowledge layer derived from audit history."""

    org_id: str = Field(min_length=1)
    audits_scanned: int = Field(ge=0)
    capped: bool
    rules: list[RuleKnowledgeEntry] = Field(default_factory=list)


class OpsAuditMetrics(BaseModel):
    """Audit-side operational metrics for the requested window."""

    audits_created: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    pending_findings: int = Field(ge=0)
    reviewed_findings: int = Field(ge=0)
    review_completion_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    total_scan_duration_ms: int = Field(ge=0)
    mean_scan_duration_ms: float | None = Field(default=None, ge=0.0)
    total_llm_cost_usd: float = Field(ge=0.0)
    mean_llm_cost_per_audit_usd: float | None = Field(default=None, ge=0.0)
    total_audit_price_usd: float = Field(ge=0.0)
    mean_gross_margin_pct: float | None = None


class OpsMonitorMetrics(BaseModel):
    """Monitor-side reliability and recovery metrics for the requested window."""

    monitors_total: int = Field(ge=0)
    runs_in_window: int = Field(ge=0)
    successful_runs: int = Field(ge=0)
    failed_runs: int = Field(ge=0)
    success_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    total_new_regressions: int = Field(ge=0)
    total_fixed: int = Field(ge=0)
    median_hours_to_resolution: float | None = Field(default=None, ge=0.0)
    unresolved_regressions: int = Field(ge=0)


class OpsMetricsResponse(BaseModel):
    """Org-scoped operational metrics: reliability, effort, cost, recovery."""

    org_id: str = Field(min_length=1)
    window_days: int = Field(ge=1)
    generated_at_utc: datetime
    audits_capped: bool
    monitors_capped: bool
    audits: OpsAuditMetrics
    monitors: OpsMonitorMetrics
    cost_per_audit_usd: float | None = Field(default=None, ge=0.0)


class IncidentListResponse(BaseModel):
    """Paginated, org-scoped incident history derived from monitor run records."""

    org_id: str = Field(min_length=1)
    window_days: int = Field(ge=1)
    generated_at_utc: datetime
    monitors_capped: bool
    total: int = Field(ge=0)
    incidents: list[IncidentRecord] = Field(default_factory=list)


class PlaybookUpsertRequest(BaseModel):
    """Create payload for an org-authored playbook (ADR-002)."""

    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    summary: str = ""
    steps: list[str] = Field(default_factory=list)
    patch_kind_hint: Literal["html_diff", "pdf_tag_action"] | None = None
    wcag_criterion: str = ""
    aoda_section: str = ""


class PlaybookPatchRequest(BaseModel):
    """Partial update payload for an org-authored playbook; bumps version."""

    title: str | None = None
    summary: str | None = None
    steps: list[str] | None = None
    patch_kind_hint: Literal["html_diff", "pdf_tag_action"] | None = None
    wcag_criterion: str | None = None
    aoda_section: str | None = None
    enabled: bool | None = None


class PlaybookApplyRequest(BaseModel):
    """Attach a playbook to a finding; records an 'applied' outcome."""

    playbook_id: str = Field(min_length=1)
    monitor_id: str | None = None


class PlaybookOutcomeStats(BaseModel):
    """Aggregate outcome counts and holds rate for one playbook."""

    by_status: dict[str, int] = Field(default_factory=dict)
    holds_rate: float | None = Field(default=None, ge=0.0, le=1.0)


class PlaybookOutcomeListResponse(BaseModel):
    """Outcome history plus aggregate stats for one playbook."""

    playbook_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    total: int = Field(ge=0)
    stats: PlaybookOutcomeStats
    outcomes: list[PlaybookOutcome] = Field(default_factory=list)


class PolicyUpsertRequest(BaseModel):
    """Create payload for an org-authored policy (ADR-003)."""

    name: str = Field(min_length=1)
    description: str = ""
    is_default: bool = False
    rules: list[PolicyRule] = Field(default_factory=list)


class PolicyPatchRequest(BaseModel):
    """Partial update payload for an org policy; bumps version and re-evaluates."""

    name: str | None = None
    description: str | None = None
    enabled: bool | None = None
    is_default: bool | None = None
    rules: list[PolicyRule] | None = None


class ComponentRegistryEntry(BaseModel):
    """Cross-audit aggregate for one component_fingerprint (ADR-004)."""

    component_fingerprint: str = Field(min_length=1)
    rule_ids: list[str] = Field(default_factory=list)
    audits_affected: int = Field(ge=0)
    pages_affected: int = Field(ge=0)
    last_seen_at_utc: datetime


class ComponentRegistryResponse(BaseModel):
    """Component-fingerprint registry page plus scan-cap flag."""

    org_id: str = Field(min_length=1)
    total: int = Field(ge=0)
    capped: bool = False
    components: list[ComponentRegistryEntry] = Field(default_factory=list)


class RuleImpactEntry(BaseModel):
    """Per-rule impact breakdown within one audit bundle."""

    rule_id: str = Field(min_length=1)
    findings: int = Field(ge=0)
    components: int = Field(ge=0)
    pages: int = Field(ge=0)
    worst_severity: SeverityLevel


class AuditImpactResponse(BaseModel):
    """Per-audit rule impact summary (ADR-004)."""

    audit_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    rules: list[RuleImpactEntry] = Field(default_factory=list)


class _RuleImpactAcc(TypedDict):
    findings: int
    components: set[str]
    pages: set[str]
    worst_rank: int
    worst_severity: SeverityLevel


def _enforce_rate_limit(request: Request, key: str) -> None:
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        return
    allowed, retry_after = limiter.allow(key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )


def _resolve_cors_origins(allow_origins: list[str] | None = None) -> list[str]:
    if allow_origins is not None:
        return allow_origins
    env_origins = os.environ.get("SERVICECORE_CORS_ORIGINS", "")
    parsed = [origin.strip() for origin in env_origins.split(",") if origin.strip()]
    return parsed if parsed else list(_DEFAULT_CORS_ORIGINS)


_OPENAPI_TAGS: list[dict[str, Any]] = [
    {"name": "Audits", "description": "Create, inspect, diff, and manage accessibility audits."},
    {"name": "Triage", "description": "Review and approve or reject remediation patches."},
    {"name": "Exports", "description": "Export audit reports in JSON, PDF, SARIF, CSV, and GitHub PRs."},
    {"name": "Monitors", "description": "Schedule and run recurring compliance monitors."},
    {"name": "Operations", "description": "Healthcheck, readiness, metrics, and webhook endpoints."},
]


def create_app(
    *,
    auth_secret: str | None = None,
    stripe_webhook_secret: str | None = None,
    store: AuditStore | None = None,
    scanner: ScannerBackend | None = None,
    synthesizer: ClaudeSynthesizer | None = None,
    allow_origins: list[str] | None = None,
    rate_limit_per_minute: int | None = None,
    enable_docs: bool | None = None,
    admin_key: str | None = None,
) -> FastAPI:
    """Build and configure the ServiceCore FastAPI application."""
    validate_scheduler_key_env()
    started_at = time.monotonic()
    resolved_docs = (
        enable_docs
        if enable_docs is not None
        else (
            os.environ.get("SERVICECORE_DEV_MODE") == "1"
            or os.environ.get("SERVICECORE_ENABLE_DOCS") == "1"
        )
    )
    app = FastAPI(
        title="ServiceCore Compliance API",
        version="0.1.0",
        docs_url="/docs" if resolved_docs else None,
        redoc_url="/redoc" if resolved_docs else None,
        openapi_tags=_OPENAPI_TAGS,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_resolve_cors_origins(allow_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        start = time.monotonic()
        response: Response | None = None
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > _MAX_REQUEST_BODY_BYTES:
                        response = JSONResponse(
                            status_code=413,
                            content={"detail": "Request body exceeds 1 MiB limit"},
                        )
                except ValueError:
                    pass
            if response is None:
                body = bytearray()
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > _MAX_REQUEST_BODY_BYTES:
                        response = JSONResponse(
                            status_code=413,
                            content={"detail": "Request body exceeds 1 MiB limit"},
                        )
                        break
                if response is None:
                    request._body = bytes(body)
        if response is None:
            response = await call_next(request)
        duration_ms = round((time.monotonic() - start) * 1000.0, 3)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.url.path.startswith(("/audits", "/monitors", "/dev/token", "/admin")):
            response.headers["Cache-Control"] = "no-store"
        _api_logger.info(
            json.dumps(
                {
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
                separators=(",", ":"),
            )
        )
        return response

    app.state.auth_secret = auth_secret
    app.state.stripe_webhook_secret = stripe_webhook_secret
    app.state.admin_key = admin_key
    if store is not None:
        resolved_store: AuditStore = store
    else:
        db_path = os.environ.get("SERVICECORE_DB_PATH")
        resolved_store = SQLiteAuditStore(db_path) if db_path else InMemoryAuditStore()
    app.state.store = resolved_store
    app.state.scanner = scanner
    app.state.synthesizer = synthesizer
    app.state.processed_stripe_events = set()
    resolved_rate_limit = rate_limit_per_minute
    if resolved_rate_limit is None:
        env_rate_limit = os.environ.get("SERVICECORE_RATE_LIMIT_PER_MINUTE")
        if env_rate_limit is not None and env_rate_limit.strip() != "":
            try:
                resolved_rate_limit = int(env_rate_limit)
            except ValueError as exc:
                raise ValueError(
                    "SERVICECORE_RATE_LIMIT_PER_MINUTE must be a positive integer"
                ) from exc
    if resolved_rate_limit is not None and resolved_rate_limit <= 0:
        raise ValueError("rate_limit_per_minute must be a positive integer")
    app.state.rate_limiter = (
        SlidingWindowRateLimiter(max_requests=resolved_rate_limit)
        if resolved_rate_limit is not None
        else None
    )

    @app.get("/healthcheck", response_model=HealthcheckResponse)
    @app.get("/healthz", response_model=HealthcheckResponse)
    def healthcheck_endpoint() -> HealthcheckResponse:
        return HealthcheckResponse(status="ok")

    @app.get("/readyz", response_model=ReadinessResponse)
    def readiness_endpoint(request: Request) -> ReadinessResponse:
        active_store = getattr(request.app.state, "store", None)
        if isinstance(active_store, SQLiteAuditStore):
            try:
                with active_store._lock:
                    conn = active_store._connect()
                    try:
                        conn.execute("SELECT 1;").fetchone()
                    finally:
                        active_store._close_if_ephemeral(conn)
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Database readiness check failed",
                ) from exc
        return ReadinessResponse(status="ready")

    def _collect_metrics(request: Request) -> MetricsResponse:
        active_store: AuditStore = request.app.state.store
        stats = active_store.get_stats()
        in_mem_stripe = len(getattr(request.app.state, "processed_stripe_events", set()))
        processed_stripe = stats.get("processed_stripe_events", 0) + in_mem_stripe
        return MetricsResponse(
            total_audits=stats.get("total_audits", 0),
            total_monitors=stats.get("total_monitors", 0),
            processed_stripe_events=processed_stripe,
            uptime_seconds=round(time.monotonic() - started_at, 3),
        )

    @app.get("/metrics", response_model=MetricsResponse)
    def metrics_endpoint(request: Request) -> MetricsResponse:
        return _collect_metrics(request)

    @app.get("/metrics/prometheus", tags=["Operations"])
    def metrics_prometheus_endpoint(request: Request) -> Response:
        metrics = _collect_metrics(request)
        active_store: AuditStore = request.app.state.store
        run_totals = active_store.monitor_run_totals()
        monitor_runs_success = run_totals.get("run:success", 0)
        monitor_runs_failed = run_totals.get("run:failed", 0)
        alert_failures = run_totals.get("alert:failed", 0)
        lines = [
            "# HELP servicecore_audits_total Total number of stored accessibility audits.",
            "# TYPE servicecore_audits_total gauge",
            f"servicecore_audits_total {metrics.total_audits}",
            "# HELP servicecore_monitors_total Total number of configured compliance monitors.",
            "# TYPE servicecore_monitors_total gauge",
            f"servicecore_monitors_total {metrics.total_monitors}",
            "# HELP servicecore_stripe_events_total Total number of processed Stripe webhook events.",
            "# TYPE servicecore_stripe_events_total counter",
            f"servicecore_stripe_events_total {metrics.processed_stripe_events}",
            "# HELP servicecore_uptime_seconds Application uptime in seconds.",
            "# TYPE servicecore_uptime_seconds gauge",
            f"servicecore_uptime_seconds {metrics.uptime_seconds}",
            "# HELP servicecore_monitor_runs_total Total monitor runs by outcome.",
            "# TYPE servicecore_monitor_runs_total counter",
            f'servicecore_monitor_runs_total{{outcome="success"}} {monitor_runs_success}',
            f'servicecore_monitor_runs_total{{outcome="failed"}} {monitor_runs_failed}',
            "# HELP servicecore_monitor_alert_failures_total Total failed monitor alert deliveries.",
            "# TYPE servicecore_monitor_alert_failures_total counter",
            f"servicecore_monitor_alert_failures_total {alert_failures}",
        ]
        return Response(
            content="\n".join(lines) + "\n",
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/dev/token", response_model=DevTokenResponse)
    def dev_token_endpoint() -> DevTokenResponse:
        if os.environ.get("SERVICECORE_DEV_MODE") != "1":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        return DevTokenResponse(
            token=mint_auth_token(
                "org_dev",
                "reviewer@servicecore.local",
                _DEV_FALLBACK_SECRET,
            ),
            org_id="org_dev",
        )

    def _require_admin_key(x_admin_key: str | None) -> None:
        configured = getattr(app.state, "admin_key", None) or os.environ.get(
            "SERVICECORE_ADMIN_KEY", ""
        )
        if not configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Admin API is not configured",
            )
        if (
            not x_admin_key
            or not hmac.compare_digest(x_admin_key, configured)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid admin key",
            )

    @app.post("/admin/tokens", response_model=AdminTokenResponse)
    def admin_mint_token_endpoint(
        body: AdminTokenCreateRequest,
        x_admin_key: str | None = Header(default=None, alias="X-ServiceCore-Admin-Key"),
    ) -> AdminTokenResponse:
        """Mint a revocable org bearer token. Requires the admin key."""
        _require_admin_key(x_admin_key)
        secret = _resolve_auth_secret(
            app.state.auth_secret if isinstance(app.state.auth_secret, str) else None
        )
        if not secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Authentication secret is not configured",
            )
        jti = uuid.uuid4().hex
        token = mint_auth_token(
            body.org_id,
            body.sub,
            secret,
            ttl_seconds=body.ttl_seconds,
            jti=jti,
        )
        expires_at_utc = datetime.now(UTC) + timedelta(seconds=body.ttl_seconds)
        record = IssuedApiToken(
            jti=jti,
            org_id=body.org_id,
            sub=body.sub,
            expires_at_utc=expires_at_utc,
        )
        app.state.store.save_api_token(record)
        return AdminTokenResponse(
            token=token,
            jti=jti,
            org_id=body.org_id,
            sub=body.sub,
            expires_at_utc=expires_at_utc,
        )

    @app.get("/admin/tokens", response_model=AdminTokenListResponse)
    def admin_list_tokens_endpoint(
        org_id: str = Query(min_length=1),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_admin_key: str | None = Header(default=None, alias="X-ServiceCore-Admin-Key"),
    ) -> AdminTokenListResponse:
        """List issued-token metadata for an org. Requires the admin key."""
        _require_admin_key(x_admin_key)
        tokens = app.state.store.list_api_tokens_for_org(
            org_id, limit=limit, offset=offset
        )
        return AdminTokenListResponse(org_id=org_id, tokens=tokens)

    @app.delete("/admin/tokens/{jti}")
    def admin_revoke_token_endpoint(
        jti: str,
        x_admin_key: str | None = Header(default=None, alias="X-ServiceCore-Admin-Key"),
    ) -> dict[str, str]:
        """Revoke an issued token by jti. Requires the admin key."""
        _require_admin_key(x_admin_key)
        if not app.state.store.revoke_api_token(jti):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Token not found or already revoked",
            )
        return {"status": "revoked", "jti": jti}

    @app.get("/audits", response_model=list[AuditBundle])
    def list_audits_endpoint(
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[AuditBundle]:
        active_store: AuditStore = request.app.state.store
        return active_store.list_for_org(tenant.org_id, limit=limit, offset=offset)

    @app.post("/audits", response_model=AuditBundle, status_code=status.HTTP_201_CREATED)
    def create_audit_endpoint(
        body: CreateAuditRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditBundle:
        _enforce_rate_limit(request, tenant.org_id)
        active_scanner: ScannerBackend | None = getattr(request.app.state, "scanner", None)
        active_synth: ClaudeSynthesizer | None = getattr(request.app.state, "synthesizer", None)
        try:
            target_parsed = urlparse(body.target_url.strip())
        except ValueError:
            target_parsed = None
        if (
            target_parsed is None
            or target_parsed.scheme.lower() not in ("http", "https")
            or not target_parsed.hostname
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="target_url must be an http(s) URL",
            )
        graph_sink: list[CrawlGraph] = []
        try:
            bundle = run_audit(
                body.target_url.strip(),
                scanner=active_scanner,
                synthesizer=active_synth,
                audit_price_usd=body.audit_price_usd,
                crawl=body.crawl,
                max_pages=body.max_pages,
                max_pdfs=body.max_pdfs,
                graph_sink=graph_sink,
            )
        except ScannerError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        scoped_bundle = bundle.model_copy(update={"org_id": tenant.org_id})
        active_store: AuditStore = request.app.state.store
        active_store.save(scoped_bundle)
        record_audit_components(active_store, scoped_bundle)
        for graph in graph_sink:
            active_store.save_audit_graph(
                graph.model_copy(update={"org_id": tenant.org_id})
            )
        _record_audit_event(
            active_store,
            tenant.org_id,
            scoped_bundle.audit_id,
            tenant.sub,
            "audit.created",
            f"Created audit for {scoped_bundle.target_url} with {len(scoped_bundle.findings)} findings",
        )
        evaluate_org_policies(active_store, scoped_bundle)
        return scoped_bundle

    @app.get("/audits/{audit_id}", response_model=AuditBundle)
    def get_audit_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditBundle:
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
        return bundle

    @app.get("/audits/{audit_id}/summary", response_model=AuditSummary)
    def get_audit_summary_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditSummary:
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

        return AuditSummary(
            audit_id=bundle.audit_id,
            org_id=bundle.org_id,
            target_url=bundle.target_url,
            created_at_utc=bundle.created_at_utc,
            total_findings=len(bundle.findings),
            pending_count=sum(1 for r in bundle.reviews if r.status == "PENDING"),
            approved_count=sum(1 for r in bundle.reviews if r.status == "APPROVED"),
            edited_count=sum(1 for r in bundle.reviews if r.status == "EDITED"),
            rejected_count=sum(1 for r in bundle.reviews if r.status == "REJECTED"),
            critical_count=sum(1 for f in bundle.findings if f.severity == "critical"),
            serious_count=sum(1 for f in bundle.findings if f.severity == "serious"),
            signed=bundle.evidence_digest is not None and bundle.signed_at_utc is not None,
            evidence_digest=bundle.evidence_digest,
            llm_cost_usd=bundle.telemetry.llm_cost_usd if bundle.telemetry is not None else None,
            estimated_gross_margin_pct=(
                bundle.telemetry.estimated_gross_margin_pct
                if bundle.telemetry is not None
                else None
            ),
        )

    @app.delete("/audits/{audit_id}", response_model=DeleteResponse)
    def delete_audit_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> DeleteResponse:
        active_store: AuditStore = request.app.state.store
        offset = 0
        while True:
            monitor_page = active_store.list_monitors_for_org(
                tenant.org_id, limit=200, offset=offset
            )
            if not monitor_page:
                break
            if any(m.baseline_audit_id == audit_id for m in monitor_page):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Audit is referenced as a monitor baseline; delete or re-baseline the monitor first",
                )
            if len(monitor_page) < 200:
                break
            offset += 200
        deleted_bundle = active_store.get(tenant.org_id, audit_id)
        if not active_store.delete_audit(tenant.org_id, audit_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
        active_store.mark_monitor_runs_pruned(tenant.org_id, audit_id)
        if deleted_bundle is not None:
            remove_audit_components(active_store, deleted_bundle)
        return DeleteResponse(deleted=True)

    @app.get("/audits/{audit_id}/diff", response_model=DiffReport)
    def diff_audit_endpoint(
        audit_id: str,
        baseline_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> DiffReport:
        active_store: AuditStore = request.app.state.store
        current = active_store.get(tenant.org_id, audit_id)
        if current is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
        baseline = active_store.get(tenant.org_id, baseline_id)
        if baseline is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Baseline audit not found",
            )
        return diff_bundles(baseline, current)

    @app.post("/monitors", response_model=MonitorSchedule, status_code=status.HTTP_201_CREATED)
    def create_monitor_endpoint(
        body: CreateMonitorRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> MonitorSchedule:
        _enforce_rate_limit(request, tenant.org_id)
        try:
            validate_public_url(body.target_url)
        except (SSRFBlockedError, ScannerError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        if body.webhook_url is not None:
            try:
                validate_public_url(body.webhook_url)
            except (SSRFBlockedError, ScannerError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"webhook_url rejected: {exc}",
                ) from exc

        active_store: AuditStore = request.app.state.store
        monitor = MonitorSchedule(
            monitor_id=f"mon-{uuid.uuid4().hex[:12]}",
            org_id=tenant.org_id,
            target_url=body.target_url,
            cadence_hours=body.cadence_hours,
            crawl=body.crawl,
            max_pages=body.max_pages,
            max_pdfs=body.max_pdfs,
            webhook_url=body.webhook_url,
            webhook_secret_ref=body.webhook_secret_ref,
        )
        active_store.save_monitor(monitor)
        return monitor

    @app.get("/monitors", response_model=list[MonitorSchedule])
    def list_monitors_endpoint(
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[MonitorSchedule]:
        active_store: AuditStore = request.app.state.store
        return active_store.list_monitors_for_org(tenant.org_id, limit=limit, offset=offset)

    @app.patch("/monitors/{monitor_id}", response_model=MonitorSchedule)
    def update_monitor_endpoint(
        monitor_id: str,
        body: UpdateMonitorRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> MonitorSchedule:
        active_store: AuditStore = request.app.state.store
        monitor = active_store.get_monitor(tenant.org_id, monitor_id)
        if monitor is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")

        updates: dict[str, Any] = {}
        if body.enabled is not None:
            updates["enabled"] = body.enabled
        if body.cadence_hours is not None:
            updates["cadence_hours"] = body.cadence_hours
        if body.crawl is not None:
            updates["crawl"] = body.crawl
        fields_set = body.model_fields_set
        if "webhook_url" in fields_set:
            if body.webhook_url is not None:
                try:
                    validate_public_url(body.webhook_url)
                except (SSRFBlockedError, ScannerError) as exc:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"webhook_url rejected: {exc}",
                    ) from exc
            updates["webhook_url"] = body.webhook_url
        if "webhook_secret_ref" in fields_set:
            updates["webhook_secret_ref"] = body.webhook_secret_ref

        updated = monitor.model_copy(update=updates) if updates else monitor
        if updates:
            active_store.save_monitor(updated)
        return updated

    @app.delete("/monitors/{monitor_id}", response_model=DeleteResponse)
    def delete_monitor_endpoint(
        monitor_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> DeleteResponse:
        active_store: AuditStore = request.app.state.store
        if not active_store.delete_monitor(tenant.org_id, monitor_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
        return DeleteResponse(deleted=True)

    @app.get("/monitors/{monitor_id}/runs", response_model=list[MonitorRunRecord])
    def list_monitor_runs_endpoint(
        monitor_id: str,
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[MonitorRunRecord]:
        active_store: AuditStore = request.app.state.store
        if active_store.get_monitor(tenant.org_id, monitor_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
        return active_store.list_monitor_runs(
            tenant.org_id, monitor_id, limit=limit, offset=offset
        )

    @app.get("/monitors/{monitor_id}/health", response_model=MonitorHealthResponse)
    def monitor_health_endpoint(
        monitor_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> MonitorHealthResponse:
        active_store: AuditStore = request.app.state.store
        monitor = active_store.get_monitor(tenant.org_id, monitor_id)
        if monitor is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
        runs = active_store.list_monitor_runs(tenant.org_id, monitor_id, limit=200, offset=0)
        successful = sum(1 for run in runs if run.run_outcome == "success")
        latest = max(runs, key=lambda run: run.run_at_utc, default=None)
        return MonitorHealthResponse(
            monitor_id=monitor.monitor_id,
            org_id=monitor.org_id,
            target_url=monitor.target_url,
            enabled=monitor.enabled,
            total_runs=len(runs),
            successful_runs=successful,
            failed_runs=len(runs) - successful,
            success_rate=(successful / len(runs)) if runs else None,
            total_new_regressions=sum(run.new_regressions_count or 0 for run in runs),
            total_fixed=sum(run.fixed_count or 0 for run in runs),
            last_run_at_utc=latest.run_at_utc if latest else None,
            last_outcome=latest.run_outcome if latest else None,
            recent_runs=[
                MonitorHealthEntry(
                    run_id=run.run_id,
                    audit_id=run.audit_id,
                    run_at_utc=run.run_at_utc,
                    run_outcome=run.run_outcome,
                    new_regressions_count=run.new_regressions_count,
                    fixed_count=run.fixed_count,
                )
                for run in runs[:20]
            ],
        )

    @app.get("/knowledge/rules", response_model=RuleKnowledgeResponse)
    def knowledge_rules_endpoint(
        request: Request,
        tenant: CurrentTenant,
    ) -> RuleKnowledgeResponse:
        active_store: AuditStore = request.app.state.store
        knowledge = compute_rule_knowledge(active_store, tenant.org_id)
        return RuleKnowledgeResponse(
            org_id=tenant.org_id,
            audits_scanned=knowledge.audits_scanned,
            capped=knowledge.capped,
            rules=[
                RuleKnowledgeEntry(
                    rule_id=entry.rule_id,
                    severity=entry.severity,
                    total_findings=entry.total_findings,
                    audits_affected=entry.audits_affected,
                    by_review_status=entry.by_review_status,
                    last_seen_at_utc=entry.last_seen_at_utc,
                )
                for entry in knowledge.rules
            ],
        )

    @app.get("/ops/metrics", response_model=OpsMetricsResponse)
    def ops_metrics_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=30, ge=1, le=365),
    ) -> OpsMetricsResponse:
        active_store: AuditStore = request.app.state.store
        snapshot = compute_ops_snapshot(
            active_store, tenant.org_id, days=days
        )
        return OpsMetricsResponse(
            org_id=tenant.org_id,
            window_days=days,
            generated_at_utc=datetime.now(UTC),
            audits_capped=snapshot.audits_capped,
            monitors_capped=snapshot.monitors_capped,
            audits=OpsAuditMetrics(
                audits_created=snapshot.audits_created,
                total_findings=snapshot.total_findings,
                pending_findings=snapshot.pending_findings,
                reviewed_findings=snapshot.reviewed_findings,
                review_completion_rate=snapshot.review_completion_rate,
                total_scan_duration_ms=snapshot.total_scan_duration_ms,
                mean_scan_duration_ms=snapshot.mean_scan_duration_ms,
                total_llm_cost_usd=snapshot.total_llm_cost_usd,
                mean_llm_cost_per_audit_usd=snapshot.mean_llm_cost_per_audit_usd,
                total_audit_price_usd=snapshot.total_audit_price_usd,
                mean_gross_margin_pct=snapshot.mean_gross_margin_pct,
            ),
            monitors=OpsMonitorMetrics(
                monitors_total=snapshot.monitors_total,
                runs_in_window=snapshot.runs_in_window,
                successful_runs=snapshot.successful_runs,
                failed_runs=snapshot.failed_runs,
                success_rate=snapshot.success_rate,
                total_new_regressions=snapshot.total_new_regressions,
                total_fixed=snapshot.total_fixed,
                median_hours_to_resolution=snapshot.median_hours_to_resolution,
                unresolved_regressions=snapshot.unresolved_regressions,
            ),
            cost_per_audit_usd=snapshot.cost_per_audit_usd,
        )

    @app.get("/incidents", response_model=IncidentListResponse)
    def list_incidents_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=90, ge=1, le=3650),
        incident_status: Literal["open", "resolved", "all"] = Query(
            default="all", alias="status"
        ),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> IncidentListResponse:
        active_store: AuditStore = request.app.state.store
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=days)

        monitor_window = collect_monitor_runs(active_store, tenant.org_id)
        monitors_capped = monitor_window.capped

        incidents = derive_incidents(
            monitor_window.monitors,
            monitor_window.runs_by_monitor,
            now=now,
        )
        filtered = [
            incident
            for incident in incidents
            if (incident_status == "all" or incident.status == incident_status)
            and (incident.status == "open" or incident.opened_at_utc >= cutoff)
        ]
        return IncidentListResponse(
            org_id=tenant.org_id,
            window_days=days,
            generated_at_utc=now,
            monitors_capped=monitors_capped,
            total=len(filtered),
            incidents=filtered[offset : offset + limit],
        )

    @app.get("/digest", response_model=DigestReport)
    def org_digest_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=30, ge=1, le=365),
    ) -> DigestReport:
        """Org-scoped executive digest: ops metrics + incidents + knowledge + playbooks."""
        active_store: AuditStore = request.app.state.store
        return build_org_digest(active_store, tenant.org_id, days=days)

    @app.get("/digest/markdown", response_class=PlainTextResponse)
    def org_digest_markdown_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=30, ge=1, le=365),
    ) -> PlainTextResponse:
        """Same digest rendered as a branded markdown executive summary."""
        active_store: AuditStore = request.app.state.store
        digest_report = build_org_digest(active_store, tenant.org_id, days=days)
        return PlainTextResponse(
            render_digest_markdown(digest_report),
            media_type="text/markdown; charset=utf-8",
        )

    @app.get("/defensibility", response_model=DefensibilityReport)
    def org_defensibility_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=30, ge=1, le=365),
    ) -> DefensibilityReport:
        """Org-scoped defensibility report: knowledge + reliability + validation."""
        active_store: AuditStore = request.app.state.store
        return build_org_defensibility(active_store, tenant.org_id, days=days)

    @app.get("/defensibility/markdown", response_class=PlainTextResponse)
    def org_defensibility_markdown_endpoint(
        request: Request,
        tenant: CurrentTenant,
        days: int = Query(default=30, ge=1, le=365),
    ) -> PlainTextResponse:
        """Same defensibility report rendered as branded markdown."""
        active_store: AuditStore = request.app.state.store
        report = build_org_defensibility(active_store, tenant.org_id, days=days)
        return PlainTextResponse(
            render_defensibility_markdown(report),
            media_type="text/markdown; charset=utf-8",
        )

    @app.get("/playbooks", response_model=list[Playbook])
    def list_playbooks_endpoint(
        request: Request,
        tenant: CurrentTenant,
        rule_id: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[Playbook]:
        """Effective playbook set: org-authored rows plus unshadowed builtins."""
        active_store: AuditStore = request.app.state.store
        return effective_playbooks(
            active_store, tenant.org_id, rule_id=rule_id, limit=limit, offset=offset
        )

    @app.post("/playbooks", response_model=Playbook, status_code=status.HTTP_201_CREATED)
    def create_playbook_endpoint(
        body: PlaybookUpsertRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> Playbook:
        _enforce_rate_limit(request, tenant.org_id)
        active_store: AuditStore = request.app.state.store
        existing = active_store.list_playbooks_for_org(
            tenant.org_id, rule_id=body.rule_id, limit=50
        )
        if any(p.enabled for p in existing):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"An enabled playbook already exists for rule_id {body.rule_id!r}",
            )
        now = datetime.now(UTC)
        playbook = Playbook(
            playbook_id=new_playbook_id(),
            org_id=tenant.org_id,
            rule_id=body.rule_id,
            title=body.title,
            summary=body.summary,
            steps=body.steps,
            patch_kind_hint=body.patch_kind_hint,
            wcag_criterion=body.wcag_criterion,
            aoda_section=body.aoda_section,
            source="org",
            version=1,
            created_at_utc=now,
            updated_at_utc=now,
        )
        active_store.save_playbook(playbook)
        return playbook

    @app.get("/playbooks/{playbook_id}", response_model=Playbook)
    def get_playbook_endpoint(
        playbook_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> Playbook:
        active_store: AuditStore = request.app.state.store
        playbook = resolve_playbook(active_store, tenant.org_id, playbook_id)
        if playbook is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
            )
        return playbook

    @app.patch("/playbooks/{playbook_id}", response_model=Playbook)
    def update_playbook_endpoint(
        playbook_id: str,
        body: PlaybookPatchRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> Playbook:
        active_store: AuditStore = request.app.state.store
        existing = active_store.get_playbook(tenant.org_id, playbook_id)
        if existing is None:
            if resolve_playbook(active_store, tenant.org_id, playbook_id) is not None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Builtin playbooks are read-only; create an org playbook for the same rule_id to override",
                )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
            )
        updates = body.model_dump(exclude_unset=True)
        if updates:
            updates["version"] = existing.version + 1
            updates["updated_at_utc"] = datetime.now(UTC)
            existing = existing.model_copy(update=updates)
            active_store.save_playbook(existing)
        return existing

    @app.delete("/playbooks/{playbook_id}", response_model=DeleteResponse)
    def delete_playbook_endpoint(
        playbook_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> DeleteResponse:
        active_store: AuditStore = request.app.state.store
        if not active_store.delete_playbook(tenant.org_id, playbook_id):
            if resolve_playbook(active_store, tenant.org_id, playbook_id) is not None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Builtin playbooks cannot be deleted; disable an org override instead",
                )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
            )
        return DeleteResponse(deleted=True)

    @app.get("/playbook-outcomes", response_model=list[PlaybookOutcome])
    def list_playbook_outcomes_all_endpoint(
        request: Request,
        tenant: CurrentTenant,
        playbook_id: str | None = Query(default=None),
        monitor_id: str | None = Query(default=None),
        outcome_status: Annotated[
            PlaybookOutcomeStatus | None, Query(alias="status")
        ] = None,
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[PlaybookOutcome]:
        """Org-scoped playbook outcome list with optional filters."""
        active_store: AuditStore = request.app.state.store
        return active_store.list_playbook_outcomes(
            tenant.org_id,
            playbook_id=playbook_id,
            monitor_id=monitor_id,
            statuses=(outcome_status,) if outcome_status is not None else None,
            limit=limit,
            offset=offset,
        )

    @app.get("/playbooks/{playbook_id}/outcomes", response_model=PlaybookOutcomeListResponse)
    def list_playbook_outcomes_endpoint(
        playbook_id: str,
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> PlaybookOutcomeListResponse:
        active_store: AuditStore = request.app.state.store
        if resolve_playbook(active_store, tenant.org_id, playbook_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
            )
        all_outcomes = active_store.list_playbook_outcomes(
            tenant.org_id, playbook_id=playbook_id, limit=1000
        )
        by_status: dict[str, int] = {}
        for outcome in all_outcomes:
            by_status[outcome.status] = by_status.get(outcome.status, 0) + 1
        resolved = by_status.get("verified_fixed", 0) + by_status.get("recurred", 0)
        holds_rate = (
            by_status.get("verified_fixed", 0) / resolved if resolved > 0 else None
        )
        page = active_store.list_playbook_outcomes(
            tenant.org_id,
            playbook_id=playbook_id,
            limit=limit,
            offset=offset,
        )
        return PlaybookOutcomeListResponse(
            playbook_id=playbook_id,
            org_id=tenant.org_id,
            total=len(all_outcomes),
            stats=PlaybookOutcomeStats(by_status=by_status, holds_rate=holds_rate),
            outcomes=page,
        )

    @app.post(
        "/playbook-outcomes/{outcome_id}/dismiss",
        response_model=PlaybookOutcome,
    )
    def dismiss_playbook_outcome_endpoint(
        outcome_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> PlaybookOutcome:
        """Mark an open playbook outcome as dismissed (terminal, user-set)."""
        active_store: AuditStore = request.app.state.store
        outcome = active_store.get_playbook_outcome(tenant.org_id, outcome_id)
        if outcome is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Outcome not found"
            )
        if outcome.status in ("recurred", "dismissed"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Outcome already terminal ({outcome.status})",
            )
        outcome.status = "dismissed"
        outcome.resolved_at_utc = datetime.now(UTC)
        active_store.save_playbook_outcome(outcome)
        return outcome

    @app.post(
        "/audits/{audit_id}/findings/{finding_id}/playbook",
        response_model=PlaybookOutcome,
        status_code=status.HTTP_201_CREATED,
    )
    def apply_playbook_endpoint(
        audit_id: str,
        finding_id: str,
        body: PlaybookApplyRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> PlaybookOutcome:
        """Record a playbook application against a finding (ADR-002).

        Creates a ``PlaybookOutcome(status="applied")`` pinned to the playbook
        version and the finding's component fingerprint. Monitor-derived
        ``verified_fixed``/``recurred`` transitions happen inside monitor runs.
        """
        _enforce_rate_limit(request, tenant.org_id)
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found"
            )
        finding = next(
            (f for f in bundle.findings if f.finding_id == finding_id), None
        )
        if finding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
            )
        playbook = resolve_playbook(active_store, tenant.org_id, body.playbook_id)
        if playbook is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found"
            )
        if playbook.rule_id != finding.rule_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Playbook rule_id {playbook.rule_id!r} does not match finding rule_id {finding.rule_id!r}",
            )
        existing_outcomes = active_store.list_playbook_outcomes(
            tenant.org_id, playbook_id=playbook.playbook_id, limit=500
        )
        if any(
            o.audit_id == audit_id
            and o.component_fingerprint == finding.component_fingerprint
            for o in existing_outcomes
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A playbook outcome already exists for this finding",
            )

        monitor_id: str | None = None
        if body.monitor_id is not None:
            monitor = active_store.get_monitor(tenant.org_id, body.monitor_id)
            if monitor is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found"
                )
            monitor_id = monitor.monitor_id
        else:
            for monitor in active_store.list_monitors_for_org(tenant.org_id, limit=200):
                if monitor.baseline_audit_id == audit_id:
                    monitor_id = monitor.monitor_id
                    break
            if monitor_id is None:
                for monitor in active_store.list_monitors_for_org(
                    tenant.org_id, limit=200
                ):
                    if monitor.target_url == bundle.target_url:
                        monitor_id = monitor.monitor_id
                        break

        outcome = PlaybookOutcome(
            outcome_id=new_outcome_id(),
            org_id=tenant.org_id,
            playbook_id=playbook.playbook_id,
            playbook_version=playbook.version,
            audit_id=audit_id,
            monitor_id=monitor_id,
            component_fingerprint=finding.component_fingerprint,
            rule_id=finding.rule_id,
            applied_at_utc=datetime.now(UTC),
            status="applied",
        )
        active_store.save_playbook_outcome(outcome)
        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "playbook.applied",
            f"Applied playbook {playbook.playbook_id} to finding {finding_id}",
        )
        return outcome

    def _validate_policy_rules(rules: list[PolicyRule]) -> None:
        known = known_rule_ids()
        for clause in rules:
            if clause.rule_id is not None and clause.rule_id not in known:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Unknown rule_id {clause.rule_id!r}; omit rule_id for a wildcard clause",
                )

    def _clear_other_default_policies(
        active_store: AuditStore, org_id: str, keep_policy_id: str
    ) -> None:
        for other in active_store.list_policies_for_org(org_id, limit=200):
            if other.policy_id != keep_policy_id and other.is_default:
                active_store.save_policy(
                    other.model_copy(update={"is_default": False})
                )

    @app.get("/policies", response_model=list[Policy])
    def list_policies_endpoint(
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[Policy]:
        """List org-authored policies, newest updated first."""
        active_store: AuditStore = request.app.state.store
        return active_store.list_policies_for_org(
            tenant.org_id, limit=limit, offset=offset
        )

    @app.post("/policies", response_model=Policy, status_code=status.HTTP_201_CREATED)
    def create_policy_endpoint(
        body: PolicyUpsertRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> Policy:
        _enforce_rate_limit(request, tenant.org_id)
        _validate_policy_rules(body.rules)
        active_store: AuditStore = request.app.state.store
        now = datetime.now(UTC)
        policy = Policy(
            policy_id=new_policy_id(),
            org_id=tenant.org_id,
            name=body.name,
            description=body.description,
            is_default=body.is_default,
            rules=body.rules,
            created_at_utc=now,
            updated_at_utc=now,
        )
        active_store.save_policy(policy)
        if policy.is_default:
            _clear_other_default_policies(active_store, tenant.org_id, policy.policy_id)
        return policy

    @app.get("/policies/{policy_id}", response_model=Policy)
    def get_policy_endpoint(
        policy_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> Policy:
        active_store: AuditStore = request.app.state.store
        policy = active_store.get_policy(tenant.org_id, policy_id)
        if policy is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found"
            )
        return policy

    @app.patch("/policies/{policy_id}", response_model=Policy)
    def update_policy_endpoint(
        policy_id: str,
        body: PolicyPatchRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> Policy:
        active_store: AuditStore = request.app.state.store
        existing = active_store.get_policy(tenant.org_id, policy_id)
        if existing is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found"
            )
        updates = body.model_dump(exclude_unset=True)
        if "rules" in updates:
            if updates["rules"] is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="rules cannot be null; send an empty list to clear clauses",
                )
            _validate_policy_rules(body.rules or [])
        if updates:
            updates["version"] = existing.version + 1
            updates["updated_at_utc"] = datetime.now(UTC)
            existing = Policy.model_validate(
                {**existing.model_dump(), **updates}
            )
            active_store.save_policy(existing)
            if existing.is_default:
                _clear_other_default_policies(
                    active_store, tenant.org_id, existing.policy_id
                )
            if "rules" in updates or "enabled" in updates:
                reevaluate_org_policy(active_store, existing)
        return existing

    @app.delete("/policies/{policy_id}", response_model=DeleteResponse)
    def delete_policy_endpoint(
        policy_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> DeleteResponse:
        active_store: AuditStore = request.app.state.store
        if not active_store.delete_policy(tenant.org_id, policy_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found"
            )
        return DeleteResponse(deleted=True)

    @app.get("/policies/{policy_id}/evaluations", response_model=list[PolicyEvaluation])
    def list_policy_evaluations_endpoint(
        policy_id: str,
        request: Request,
        tenant: CurrentTenant,
        audit_id: str | None = Query(default=None),
        evaluation_status: Annotated[
            PolicyEvaluationStatus | None, Query(alias="status")
        ] = None,
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[PolicyEvaluation]:
        """Verdict history for one policy, newest first."""
        active_store: AuditStore = request.app.state.store
        if active_store.get_policy(tenant.org_id, policy_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found"
            )
        return active_store.list_policy_evaluations(
            tenant.org_id,
            policy_id=policy_id,
            audit_id=audit_id,
            statuses=(evaluation_status,) if evaluation_status is not None else None,
            limit=limit,
            offset=offset,
        )

    @app.get("/audits/{audit_id}/policy-evaluations", response_model=list[PolicyEvaluation])
    def list_audit_policy_evaluations_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[PolicyEvaluation]:
        """All policy verdicts recorded for one audit bundle."""
        active_store: AuditStore = request.app.state.store
        if active_store.get(tenant.org_id, audit_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found"
            )
        return active_store.list_policy_evaluations(
            tenant.org_id,
            audit_id=audit_id,
            limit=limit,
            offset=offset,
        )

    @app.get("/audits/{audit_id}/graph", response_model=CrawlGraph)
    def get_audit_graph_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> CrawlGraph:
        """Persisted crawl graph for one audit (ADR-004)."""
        active_store: AuditStore = request.app.state.store
        if active_store.get(tenant.org_id, audit_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found"
            )
        graph = active_store.get_audit_graph(tenant.org_id, audit_id)
        if graph is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Crawl graph not found for this audit",
            )
        return graph

    @app.get("/audits/{audit_id}/impact", response_model=AuditImpactResponse)
    def get_audit_impact_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditImpactResponse:
        """Per-rule impact breakdown for one audit bundle (ADR-004)."""
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found"
            )
        by_rule: dict[str, _RuleImpactAcc] = {}
        for finding in bundle.findings:
            entry = by_rule.setdefault(
                finding.rule_id,
                {
                    "findings": 0,
                    "components": set(),
                    "pages": set(),
                    "worst_rank": -1,
                    "worst_severity": "minor",
                },
            )
            entry["findings"] += 1
            entry["components"].add(finding.component_fingerprint)
            entry["pages"].add(finding.target_url)
            rank = SEVERITY_RANK[finding.severity]
            if rank > entry["worst_rank"]:
                entry["worst_rank"] = rank
                entry["worst_severity"] = finding.severity
        rules = [
            RuleImpactEntry(
                rule_id=rule_id,
                findings=entry["findings"],
                components=len(entry["components"]),
                pages=len(entry["pages"]),
                worst_severity=entry["worst_severity"],
            )
            for rule_id, entry in by_rule.items()
        ]
        rules.sort(key=lambda r: (-r.findings, r.rule_id))
        return AuditImpactResponse(
            audit_id=audit_id,
            org_id=tenant.org_id,
            target_url=bundle.target_url,
            rules=rules,
        )

    @app.get("/knowledge/components", response_model=ComponentRegistryResponse)
    def list_component_registry_endpoint(
        request: Request,
        tenant: CurrentTenant,
        rule_id: str | None = Query(default=None),
        component_fingerprint: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> ComponentRegistryResponse:
        """Cross-audit component-fingerprint registry (ADR-004).

        Reads the persisted registry accumulated at audit ingest; on first
        read for an org with pre-existing audits it backfills from the
        most recent 2000 bundles (``capped`` flags truncation). Rule-scoped
        queries fall back to computing over the 500-audit window because
        persisted rows cannot attribute audits to a specific rule.
        """
        active_store: AuditStore = request.app.state.store
        if rule_id is not None:
            data, capped = compute_component_registry(
                active_store,
                tenant.org_id,
                rule_id=rule_id,
                component_fingerprint=component_fingerprint,
            )
            rows = [
                ComponentRegistryEntry(
                    component_fingerprint=e.component_fingerprint,
                    rule_ids=e.rule_ids,
                    audits_affected=e.audits_affected,
                    pages_affected=e.pages_affected,
                    last_seen_at_utc=e.last_seen_at_utc,
                )
                for e in data
            ]
        else:
            persisted, capped = list_component_registry(active_store, tenant.org_id)
            rows = [
                ComponentRegistryEntry(
                    component_fingerprint=e.component_fingerprint,
                    rule_ids=e.rule_ids,
                    audits_affected=len(e.audit_ids),
                    pages_affected=len(e.pages),
                    last_seen_at_utc=e.last_seen_at_utc,
                )
                for e in persisted
                if component_fingerprint is None
                or e.component_fingerprint == component_fingerprint
            ]
        return ComponentRegistryResponse(
            org_id=tenant.org_id,
            total=len(rows),
            capped=capped,
            components=rows[offset : offset + limit],
        )

    @app.post("/monitors/{monitor_id}/run", response_model=MonitorRunResult)
    def run_monitor_endpoint(
        monitor_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> MonitorRunResult:
        active_store: AuditStore = request.app.state.store
        monitor = active_store.get_monitor(tenant.org_id, monitor_id)
        if monitor is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
        _enforce_rate_limit(request, tenant.org_id)

        active_scanner: ScannerBackend | None = getattr(request.app.state, "scanner", None)
        active_synth: ClaudeSynthesizer | None = getattr(request.app.state, "synthesizer", None)
        try:
            return execute_monitor_run(
                active_store,
                monitor,
                scanner=active_scanner,
                synthesizer=active_synth,
                propagate_errors=True,
            )
        except ScannerError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    @app.post("/monitors/run-due", response_model=DueMonitorsResult)
    def run_due_monitors_endpoint(
        request: Request,
        tenant: SchedulerOrTenant,
        body: RunDueMonitorsRequest | None = None,
    ) -> DueMonitorsResult:
        # Scheduler-key callers get their own rate-limit bucket so a busy org's
        # API traffic cannot 429 its own scheduler sweep (and vice versa).
        rate_limit_key = (
            f"scheduler:{tenant.org_id}" if tenant.sub == "scheduler" else tenant.org_id
        )
        _enforce_rate_limit(request, rate_limit_key)
        active_store: AuditStore = request.app.state.store
        active_scanner: ScannerBackend | None = getattr(request.app.state, "scanner", None)
        active_synth: ClaudeSynthesizer | None = getattr(request.app.state, "synthesizer", None)
        webhook_url = body.webhook_url if body is not None else None
        try:
            return run_due_monitors(
                active_store,
                tenant.org_id,
                scanner=active_scanner,
                synthesizer=active_synth,
                webhook_url=webhook_url,
            )
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        except ScannerError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    @app.patch("/audits/{audit_id}/findings/{finding_id}", response_model=AuditBundle)
    def update_finding_review_endpoint(
        audit_id: str,
        finding_id: str,
        body: UpdateFindingReviewRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditBundle:
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

        findings_by_id = {f.finding_id: f for f in bundle.findings}
        if finding_id not in findings_by_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        updated_patches = list(bundle.patches)
        if body.edited_after_snippet is not None:
            try:
                sanitize_html_snippet(body.edited_after_snippet)
            except EvidenceMismatchError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=str(exc),
                ) from exc

            new_patches = []
            for patch in updated_patches:
                if patch.finding_id == finding_id and patch.patch_kind == "html_diff":
                    candidate = patch.model_copy(
                        update={
                            "after_snippet": body.edited_after_snippet,
                            "synthesized_by": "human_edit",
                        }
                    )
                    try:
                        validate_patch_binding(candidate, findings_by_id)
                    except EvidenceMismatchError as exc:
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail=str(exc),
                        ) from exc
                    new_patches.append(candidate)
                else:
                    new_patches.append(patch)
            updated_patches = new_patches

        try:
            new_review = FindingReview(
                finding_id=finding_id,
                status=body.status,
                rejection_reason=body.rejection_reason,
                reviewer_id=tenant.sub,
                signed_at_utc=datetime.now(UTC),
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        updated_reviews = [r for r in bundle.reviews if r.finding_id != finding_id]
        updated_reviews.append(new_review)

        updated_bundle = bundle.model_copy(
            update={
                "patches": updated_patches,
                "reviews": updated_reviews,
                "reviewer_id": None,
                "signed_at_utc": None,
                "evidence_digest": None,
            }
        )
        active_store.save(updated_bundle)
        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "finding.reviewed",
            f"Finding {finding_id} marked {body.status}",
        )
        return updated_bundle

    @app.post("/audits/{audit_id}/findings/bulk-review", response_model=AuditBundle)
    def bulk_review_endpoint(
        audit_id: str,
        body: BulkReviewRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> AuditBundle:
        """Bulk approve or reject findings in an audit bundle with patch-binding checks."""
        active_store: AuditStore = request.app.state.store
        bundle = active_store.get(tenant.org_id, audit_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

        findings_by_id = {f.finding_id: f for f in bundle.findings}
        patches_by_finding = {p.finding_id: p for p in bundle.patches}
        reviews_by_finding = {r.finding_id: r for r in bundle.reviews}

        if body.finding_ids is None:
            target_ids = [
                f.finding_id
                for f in bundle.findings
                if (existing := reviews_by_finding.get(f.finding_id)) is None
                or existing.status == "PENDING"
            ]
        else:
            for fid in body.finding_ids:
                if fid not in findings_by_id:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Finding not found: {fid}",
                    )
            target_ids = list(dict.fromkeys(body.finding_ids))

        if body.status == "APPROVED":
            final_target_ids: list[str] = []
            for fid in target_ids:
                patch = patches_by_finding.get(fid)
                if patch is None:
                    if body.finding_ids is not None:
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail=f"Finding {fid} has no remediation patch to approve",
                        )
                    continue
                try:
                    validate_patch_binding(patch, findings_by_id)
                except EvidenceMismatchError as exc:
                    if body.finding_ids is not None:
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail=str(exc),
                        ) from exc
                    continue
                final_target_ids.append(fid)
        else:
            final_target_ids = target_ids

        now = datetime.now(UTC)
        for fid in final_target_ids:
            try:
                reviews_by_finding[fid] = FindingReview(
                    finding_id=fid,
                    status=body.status,
                    rejection_reason=body.rejection_reason,
                    reviewer_id=tenant.sub,
                    signed_at_utc=now,
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=str(exc),
                ) from exc

        existing_ids = {r.finding_id for r in bundle.reviews}
        updated_reviews = [reviews_by_finding[r.finding_id] for r in bundle.reviews]
        for fid in final_target_ids:
            if fid not in existing_ids:
                updated_reviews.append(reviews_by_finding[fid])

        updated_bundle = bundle.model_copy(
            update={
                "reviews": updated_reviews,
                "reviewer_id": None,
                "signed_at_utc": None,
                "evidence_digest": None,
            }
        )
        active_store.save(updated_bundle)
        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "finding.bulk_reviewed",
            f"Bulk reviewed {len(final_target_ids)} findings as {body.status}",
        )
        return updated_bundle

    def _sign_and_verify_audit(
        active_store: AuditStore,
        org_id: str,
        audit_id: str,
        reviewer_id: str,
    ) -> AuditBundle:
        """Load, sign, verify, and persist an audit bundle for certified export."""
        bundle = active_store.get(org_id, audit_id)
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")

        try:
            signed_bundle = sign_bundle(bundle, reviewer_id=reviewer_id)
        except UnsignedFindingError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except EvidenceMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        try:
            ok, reason = verify_bundle(signed_bundle)
        except EvidenceMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        if not ok:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)

        active_store.save(signed_bundle)
        return signed_bundle

    @app.post("/audits/{audit_id}/export", response_model=ExportResponse)
    def export_audit_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> ExportResponse:
        active_store: AuditStore = request.app.state.store
        signed_bundle = _sign_and_verify_audit(active_store, tenant.org_id, audit_id, tenant.sub)
        html_report = render_report_html(signed_bundle, draft=False)
        github_md = export_github_issues(signed_bundle)
        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "audit.exported",
            f"Exported signed audit (digest={signed_bundle.evidence_digest or ''})",
        )
        return ExportResponse(
            audit_id=signed_bundle.audit_id,
            evidence_digest=signed_bundle.evidence_digest or "",
            html_report=html_report,
            github_issues_markdown=github_md,
        )

    @app.post("/audits/{audit_id}/export/pdf")
    def export_audit_pdf_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> Response:
        active_store: AuditStore = request.app.state.store
        signed_bundle = _sign_and_verify_audit(active_store, tenant.org_id, audit_id, tenant.sub)
        try:
            html_report = render_report_html(signed_bundle, draft=False)
        except UnsignedFindingError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except EvidenceMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        # Deferred import so non-PDF workflows and unsigned checks do not require native pango/gobject at import time.
        import weasyprint

        pdf_bytes: bytes = weasyprint.HTML(string=html_report).write_pdf()
        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "audit.exported_pdf",
            f"Exported PDF report ({len(pdf_bytes)} bytes, digest={signed_bundle.evidence_digest or ''})",
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="servicecore-{audit_id}.pdf"',
                "X-Evidence-Digest": signed_bundle.evidence_digest or "",
            },
        )

    @app.get("/audits/{audit_id}/export/sarif")
    def export_audit_sarif_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> dict[str, Any]:
        active_store: AuditStore = request.app.state.store
        signed_bundle = _sign_and_verify_audit(active_store, tenant.org_id, audit_id, tenant.sub)
        try:
            return export_sarif(signed_bundle)
        except UnsignedFindingError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @app.get("/audits/{audit_id}/export/csv")
    def export_audit_csv_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
    ) -> Response:
        active_store: AuditStore = request.app.state.store
        signed_bundle = _sign_and_verify_audit(active_store, tenant.org_id, audit_id, tenant.sub)
        try:
            csv_text = export_csv(signed_bundle)
        except UnsignedFindingError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="servicecore-{audit_id}.csv"',
                "X-Evidence-Digest": signed_bundle.evidence_digest or "",
            },
        )

    @app.post("/audits/{audit_id}/publish/github", response_model=PublishGitHubResponse)
    def publish_github_endpoint(
        audit_id: str,
        body: PublishGitHubRequest,
        request: Request,
        tenant: CurrentTenant,
    ) -> PublishGitHubResponse:
        active_store: AuditStore = request.app.state.store
        signed_bundle = _sign_and_verify_audit(active_store, tenant.org_id, audit_id, tenant.sub)
        github_client: httpx.Client | None = getattr(request.app.state, "github_client", None)
        try:
            issues = publish_bundle_to_github(
                signed_bundle,
                repo=body.repo,
                token=body.github_token,
                client=github_client,
            )
        except UnsignedFindingError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"GitHub API request failed: {exc}",
            ) from exc

        _record_audit_event(
            active_store,
            tenant.org_id,
            audit_id,
            tenant.sub,
            "audit.published_github",
            f"Published {len(issues)} issues to {body.repo}",
        )
        return PublishGitHubResponse(
            audit_id=signed_bundle.audit_id,
            issues_created=len(issues),
            issues=issues,
        )

    @app.get("/audits/{audit_id}/events", response_model=list[AuditEvent])
    def list_audit_events_endpoint(
        audit_id: str,
        request: Request,
        tenant: CurrentTenant,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[AuditEvent]:
        """Return chronological immutable compliance events for an audit.

        Synthetic audit ids (``monitor:{monitor_id}``) have no bundle row but
        do carry ``monitor.*``/``alert.*`` events — serve those instead of 404.
        """
        active_store: AuditStore = request.app.state.store
        if active_store.get(tenant.org_id, audit_id) is None and not active_store.list_events(
            tenant.org_id, audit_id, limit=1
        ):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found")
        return active_store.list_events(tenant.org_id, audit_id, limit=limit, offset=offset)

    @app.post("/webhooks/stripe", response_model=WebhookResponse)
    async def stripe_webhook_endpoint(
        request: Request,
        stripe_signature: str | None = Header(default=None, alias="Stripe-Signature"),
    ) -> WebhookResponse:
        raw_body = await request.body()
        configured_secret: str | None = getattr(request.app.state, "stripe_webhook_secret", None)
        webhook_secret = configured_secret or os.environ.get("STRIPE_WEBHOOK_SECRET", "")
        if not _verify_stripe_signature(raw_body, stripe_signature, webhook_secret):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Stripe signature",
            )

        try:
            event: Any = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid webhook JSON payload",
            ) from exc

        if not isinstance(event, dict) or not isinstance(event.get("id"), str) or not event["id"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Webhook payload missing event id",
            )

        event_id: str = event["id"]
        active_store = getattr(request.app.state, "store", None)
        if active_store is not None and hasattr(active_store, "record_stripe_event"):
            if not active_store.record_stripe_event(event_id):
                return WebhookResponse(status="duplicate")
            return WebhookResponse(status="processed")

        seen_events: set[str] = request.app.state.processed_stripe_events
        if event_id in seen_events:
            return WebhookResponse(status="duplicate")

        seen_events.add(event_id)
        return WebhookResponse(status="processed")

    return app
