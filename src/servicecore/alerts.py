from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import httpx
from pydantic import BaseModel, Field

from servicecore.cli import run_audit
from servicecore.exporter import diff_bundles
from servicecore.ops import record_audit_components
from servicecore.playbooks import derive_playbook_outcomes
from servicecore.policies import evaluate_org_policies
from servicecore.scanners import ScannerBackend, validate_public_url
from servicecore.schemas import (
    AuditBundle,
    AuditEvent,
    CrawlGraph,
    DiffReport,
    MonitorRunRecord,
    MonitorRunResult,
    MonitorSchedule,
    SSRFBlockedError,
)
from servicecore.synthesizer import ClaudeSynthesizer

if TYPE_CHECKING:
    from servicecore.api import AuditStore

logger = logging.getLogger(__name__)

_ALERT_RETRY_DELAYS: tuple[float, ...] = (0.5, 1.0)

__all__ = [
    "DueMonitorsResult",
    "MonitorRunFailedPayload",
    "RegressionAlertPayload",
    "build_regression_alert",
    "dispatch_webhook_alert",
    "execute_monitor_run",
    "list_due_monitors",
    "run_due_monitors",
    "sign_webhook_payload",
    "verify_webhook_signature",
]


class RegressionAlertPayload(BaseModel):
    """Webhook alert payload emitted when a scheduled monitor detects new regressions."""

    monitor_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    audit_id: str = Field(min_length=1)
    baseline_audit_id: str = Field(min_length=1)
    new_regressions_count: int = Field(ge=0)
    rule_ids: list[str] = Field(default_factory=list)
    triggered_at_utc: datetime
    text: str = Field(min_length=1)


class MonitorRunFailedPayload(BaseModel):
    """Webhook payload emitted when a monitor run fails (scan or post-run error)."""

    monitor_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    error: str = Field(min_length=1)
    run_at_utc: datetime
    text: str = Field(min_length=1)


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def build_regression_alert(
    monitor: MonitorSchedule,
    diff: DiffReport,
    audit: AuditBundle,
    *,
    now: datetime | None = None,
) -> RegressionAlertPayload:
    """Build a structured regression alert payload from a monitor diff and audit bundle."""
    triggered_at = _ensure_utc(now) if now is not None else datetime.now(UTC)
    rule_ids = list(dict.fromkeys(item.rule_id for item in diff.new_regressions))
    new_regressions_count = len(diff.new_regressions)
    rules_summary = ", ".join(rule_ids) if rule_ids else "none"
    text = (
        f"Accessibility regression alert for {monitor.target_url} "
        f"(monitor {monitor.monitor_id}): {new_regressions_count} new regression(s) "
        f"in audit {audit.audit_id} vs baseline {diff.baseline_audit_id} "
        f"[rules: {rules_summary}]."
    )
    return RegressionAlertPayload(
        monitor_id=monitor.monitor_id,
        org_id=monitor.org_id,
        target_url=monitor.target_url,
        audit_id=audit.audit_id,
        baseline_audit_id=diff.baseline_audit_id,
        new_regressions_count=new_regressions_count,
        rule_ids=rule_ids,
        triggered_at_utc=triggered_at,
        text=text,
    )


def sign_webhook_payload(
    raw_body: bytes,
    secret: str,
    *,
    timestamp: str | None = None,
) -> str:
    """Compute an HMAC-SHA256 signature header value for a raw webhook request body."""
    signed_payload = (
        f"{timestamp}.".encode() + raw_body if timestamp is not None else raw_body
    )
    return "sha256=" + hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    raw_body: bytes,
    signature_header: str | None,
    secret: str,
    *,
    timestamp_header: str | None = None,
    max_age_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify an incoming X-ServiceCore-Signature-256 header in constant time."""
    if not signature_header or not secret:
        return False
    if timestamp_header is not None:
        try:
            ts = int(timestamp_header)
        except ValueError:
            return False
        current_now = int(time.time()) if now is None else now
        if abs(current_now - ts) > max_age_seconds:
            return False
        expected = sign_webhook_payload(raw_body, secret, timestamp=timestamp_header)
        return hmac.compare_digest(signature_header, expected)
    expected = sign_webhook_payload(raw_body, secret)
    return hmac.compare_digest(signature_header, expected)


def dispatch_webhook_alert(
    webhook_url: str,
    payload: BaseModel,
    *,
    signing_secret: str | None = None,
    client: httpx.Client | None = None,
    event: str = "monitor.regression",
) -> bool:
    """Validate webhook_url against SSRF and POST the alert payload, returning True on 2xx."""
    validated_url = validate_public_url(webhook_url)
    body_bytes = json.dumps(
        payload.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    secret = (
        signing_secret
        if signing_secret is not None
        else os.environ.get("SERVICECORE_WEBHOOK_SECRET")
    ) or None
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-ServiceCore-Event": event,
        "X-ServiceCore-Timestamp": ts,
    }
    if secret:
        headers["X-ServiceCore-Signature-256"] = sign_webhook_payload(
            body_bytes, secret, timestamp=ts
        )
    if client is not None:
        with client.stream("POST", validated_url, content=body_bytes, headers=headers) as response:
            return bool(response.is_success)
    with httpx.Client(timeout=10.0, trust_env=False) as managed_client, managed_client.stream(
        "POST", validated_url, content=body_bytes, headers=headers
    ) as response:
        return bool(response.is_success)


class DueMonitorsResult(BaseModel):
    """Outcome of a run-due sweep: per-monitor results plus bound/truncation metadata."""

    results: list[MonitorRunResult] = Field(default_factory=list)
    truncated: bool = False
    remaining_due: int = 0


def _monitor_secret_env_name(org_id: str, ref: str) -> str:
    """Per-org webhook secret env name: SERVICECORE_WEBHOOK_SECRET_<ORG>_<REF>.

    ``<ORG>`` is the uppercase hex encoding of the UTF-8 org_id. Hex is injective
    (distinct org_ids always produce distinct env names) and uses only
    ``[0-9A-F]``, so it cannot collide with the ``[A-Z0-9_]+`` ref charset or fold
    case/separator variants like ``org-a``/``org_a``/``Org A`` into one name.
    Compute it with ``python -c "print('ORG_ID'.encode().hex().upper())"``.
    """
    org_suffix = org_id.encode("utf-8").hex().upper()
    return f"SERVICECORE_WEBHOOK_SECRET_{org_suffix}_{ref}"


def _resolve_webhook_secret(
    monitor: MonitorSchedule,
    fallback_secret: str | None,
) -> tuple[str | None, bool]:
    """Resolve the alert signing secret; returns (secret, unresolvable_configured_ref)."""
    if monitor.webhook_secret_ref:
        value = os.environ.get(_monitor_secret_env_name(monitor.org_id, monitor.webhook_secret_ref))
        if not value:
            return None, True
        return value, False
    if fallback_secret is not None:
        return fallback_secret, False
    return os.environ.get("SERVICECORE_WEBHOOK_SECRET") or None, False


def _dispatch_alert_with_retry(
    webhook_url: str,
    payload: BaseModel,
    *,
    signing_secret: str | None,
    client: httpx.Client | None,
    delays: tuple[float, ...] = _ALERT_RETRY_DELAYS,
    event: str = "monitor.regression",
) -> tuple[bool, int]:
    """POST the alert with bounded retries on transient failures.

    SSRF-blocked URLs fail immediately without retry (deterministic rejection);
    transport errors and non-2xx responses retry up to len(delays)+1 attempts.
    Returns (delivered, attempts_made).
    """
    attempts = len(delays) + 1
    for attempt in range(attempts):
        try:
            if dispatch_webhook_alert(
                webhook_url,
                payload,
                signing_secret=signing_secret,
                client=client,
                event=event,
            ):
                return True, attempt + 1
        except SSRFBlockedError:
            return False, attempt + 1
        except Exception as exc:  # noqa: BLE001 - transient transport error, retried below
            logger.warning("webhook dispatch attempt %d failed: %s", attempt + 1, exc)
        if attempt < len(delays):
            time.sleep(delays[attempt])
    return False, attempts


def _record_alert_event(
    store: AuditStore,
    org_id: str,
    audit_id: str,
    action: str,
    detail: dict[str, object],
) -> None:
    """Persist an alert.delivered/alert.failed audit event for replay/audit trail."""
    store.record_event(
        AuditEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            org_id=org_id,
            audit_id=audit_id,
            actor_sub="system:monitor-scheduler",
            action=action,
            detail=json.dumps(detail, sort_keys=True),
            created_at_utc=datetime.now(UTC),
        )
    )


def _persist_monitor_run_state(
    store: AuditStore,
    monitor: MonitorSchedule,
    updates: dict[str, object],
) -> MonitorSchedule | None:
    """Write run-owned fields onto the freshest stored monitor.

    Re-fetches and merges inside a single store operation so a concurrent
    PATCH (disable, cadence, webhook change) is not silently reverted by the
    stale pre-run snapshot. Returns the merged monitor, or None when the
    monitor was deleted mid-run.
    """
    return store.update_monitor(monitor.org_id, monitor.monitor_id, updates)


def _record_run_failure(
    store: AuditStore,
    monitor: MonitorSchedule,
    run_record: MonitorRunRecord,
    *,
    now: datetime,
    error: str,
) -> MonitorSchedule:
    """Mark the run failed, advance cadence, persist the row + failure event.

    Returns the freshest stored monitor (or the pre-run snapshot when the
    monitor was deleted mid-run) so callers can build a result without
    resurrecting stale config.
    """
    run_record.run_outcome = "failed"
    run_record.error_detail = error[:500]
    updated_monitor = _persist_monitor_run_state(
        store, monitor, {"last_run_at_utc": now}
    ) or monitor
    store.save_monitor_run(run_record)
    store.record_event(
        AuditEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            org_id=monitor.org_id,
            audit_id=f"monitor:{monitor.monitor_id}",
            actor_sub="system:monitor-scheduler",
            action="monitor.run_failed",
            detail=json.dumps({"error": error[:500], "run_id": run_record.run_id}, sort_keys=True),
            created_at_utc=now,
        )
    )
    return updated_monitor


def _notify_run_failure(
    store: AuditStore,
    monitor: MonitorSchedule,
    run_record: MonitorRunRecord,
    *,
    error: str,
    now: datetime,
    webhook_url: str | None,
    webhook_secret: str | None,
    client: httpx.Client | None,
    delays: tuple[float, ...],
) -> None:
    """Dispatch a signed ``monitor_run.failed`` event to the monitor's webhook.

    Reuses the regression alert dispatch/retry/signing path. The monitor's
    cadence bounds notification frequency — a persistently failing target
    alerts once per scheduled run, which is the intended failure-visibility
    behavior. Skipped silently when the monitor was deleted mid-run or has
    no webhook configured; dispatch failures are recorded as alert.failed
    events but never mask the original run failure.
    """
    fresh = store.get_monitor(monitor.org_id, monitor.monitor_id)
    if fresh is None:
        return
    effective_webhook_url = webhook_url or fresh.webhook_url
    if effective_webhook_url is None:
        return
    payload = MonitorRunFailedPayload(
        monitor_id=fresh.monitor_id,
        org_id=fresh.org_id,
        target_url=fresh.target_url,
        run_id=run_record.run_id,
        error=error[:500],
        run_at_utc=run_record.run_at_utc,
        text=(
            f"Monitor run failed for {fresh.target_url} "
            f"(monitor {fresh.monitor_id}): {error[:200]}"
        ),
    )
    secret, unresolvable_ref = _resolve_webhook_secret(fresh, webhook_secret)
    event_detail: dict[str, object] = {
        "event": "monitor_run.failed",
        "payload": payload.model_dump(mode="json"),
        "webhook_url": effective_webhook_url,
        "signed": bool(secret),
    }
    if fresh.webhook_secret_ref is not None:
        event_detail["webhook_secret_ref"] = fresh.webhook_secret_ref
    if unresolvable_ref:
        event_detail["reason"] = (
            f"webhook_secret_ref '{fresh.webhook_secret_ref}' is not resolvable; "
            "failure alert not sent (fail-closed)"
        )
        event_detail["attempts"] = 0
        _record_alert_event(
            store,
            monitor.org_id,
            f"monitor:{monitor.monitor_id}",
            "alert.failed",
            event_detail,
        )
        return
    try:
        delivered, attempts_made = _dispatch_alert_with_retry(
            effective_webhook_url,
            payload,
            signing_secret=secret,
            client=client,
            delays=delays,
            event="monitor_run.failed",
        )
    except Exception as exc:  # noqa: BLE001 - notification must not mask run failure
        logger.warning("monitor_run.failed dispatch error: %s", exc)
        delivered, attempts_made = False, 0
    event_detail["attempts"] = attempts_made
    if not delivered:
        event_detail["reason"] = "dispatch failed after retries"
    _record_alert_event(
        store,
        monitor.org_id,
        f"monitor:{monitor.monitor_id}",
        "alert.delivered" if delivered else "alert.failed",
        event_detail,
    )


_RUN_CLAIM_TTL_SECONDS = 600.0


def execute_monitor_run(
    store: AuditStore,
    monitor: MonitorSchedule,
    *,
    scanner: ScannerBackend | None = None,
    synthesizer: ClaudeSynthesizer | None = None,
    now: datetime | None = None,
    webhook_url: str | None = None,
    webhook_secret: str | None = None,
    client: httpx.Client | None = None,
    propagate_errors: bool = False,
    alert_retry_delays: tuple[float, ...] = _ALERT_RETRY_DELAYS,
) -> MonitorRunResult:
    """Claim exclusive run rights, then execute one monitor run end-to-end.

    Fencing (T1): only one ``execute_monitor_run`` per monitor may be in
    flight — scheduler retries overlapping a manual run (or a duplicate
    Cloud Scheduler delivery) get a skipped result instead of a duplicate
    audit, double baseline write, or double alert. Claims carry a TTL so an
    orphaned claim from a killed run self-heals.
    """
    claim_token = f"claim-{uuid.uuid4().hex[:12]}"
    if not store.try_claim_monitor_run(
        monitor.org_id,
        monitor.monitor_id,
        claim_token=claim_token,
        ttl_seconds=_RUN_CLAIM_TTL_SECONDS,
        now=now,
    ):
        return MonitorRunResult(
            monitor=monitor,
            error="monitor run already in progress",
        )
    try:
        return _execute_monitor_run_inner(
            store,
            monitor,
            scanner=scanner,
            synthesizer=synthesizer,
            now=now,
            webhook_url=webhook_url,
            webhook_secret=webhook_secret,
            client=client,
            propagate_errors=propagate_errors,
            alert_retry_delays=alert_retry_delays,
        )
    finally:
        store.release_monitor_run_claim(
            monitor.org_id, monitor.monitor_id, claim_token=claim_token
        )


def _execute_monitor_run_inner(
    store: AuditStore,
    monitor: MonitorSchedule,
    *,
    scanner: ScannerBackend | None = None,
    synthesizer: ClaudeSynthesizer | None = None,
    now: datetime | None = None,
    webhook_url: str | None = None,
    webhook_secret: str | None = None,
    client: httpx.Client | None = None,
    propagate_errors: bool = False,
    alert_retry_delays: tuple[float, ...] = _ALERT_RETRY_DELAYS,
) -> MonitorRunResult:
    """Execute one monitor run end-to-end and persist its MonitorRunRecord.

    Shared by the manual run endpoint and the scheduler due-sweep so both paths
    produce identical run rows, baseline updates, and alert dispatch. When
    ``propagate_errors`` is True the original exception is re-raised after the
    failure is recorded (manual endpoint maps it to HTTP 400).
    """
    current_now = _ensure_utc(now) if now is not None else datetime.now(UTC)
    run_record = MonitorRunRecord(
        run_id=f"run-{uuid.uuid4().hex[:12]}",
        org_id=monitor.org_id,
        monitor_id=monitor.monitor_id,
        run_at_utc=current_now,
        run_outcome="failed",
    )
    store.save_monitor_run(run_record)

    try:
        graph_sink: list[CrawlGraph] = []
        bundle = run_audit(
            monitor.target_url,
            scanner=scanner,
            synthesizer=synthesizer,
            crawl=monitor.crawl,
            max_pages=monitor.max_pages,
            max_pdfs=monitor.max_pdfs,
            graph_sink=graph_sink,
        )
    except Exception as exc:
        updated_monitor = _record_run_failure(
            store, monitor, run_record, now=current_now, error=str(exc)
        )
        _notify_run_failure(
            store,
            monitor,
            run_record,
            error=str(exc),
            now=current_now,
            webhook_url=webhook_url,
            webhook_secret=webhook_secret,
            client=client,
            delays=alert_retry_delays,
        )
        if propagate_errors:
            raise
        return MonitorRunResult(
            monitor=updated_monitor,
            run_record=run_record,
            error=str(exc),
        )

    try:
        scoped_bundle = bundle.model_copy(update={"org_id": monitor.org_id})
        store.save(scoped_bundle)
        record_audit_components(store, scoped_bundle)
        for graph in graph_sink:
            store.save_audit_graph(
                graph.model_copy(update={"org_id": monitor.org_id})
            )
        evaluate_org_policies(
            store, scoped_bundle, monitor_id=monitor.monitor_id
        )

        diff: DiffReport | None = None
        if monitor.baseline_audit_id is not None:
            baseline = store.get(monitor.org_id, monitor.baseline_audit_id)
            if baseline is not None:
                diff = diff_bundles(baseline, scoped_bundle)

        if diff is not None:
            run_record.new_regressions_count = len(diff.new_regressions)
            run_record.fixed_count = len(diff.fixed)
            derive_playbook_outcomes(
                store,
                monitor.org_id,
                monitor.monitor_id,
                diff,
                run_record,
                now=current_now,
            )

        persisted_monitor = _persist_monitor_run_state(
            store,
            monitor,
            {
                "baseline_audit_id": scoped_bundle.audit_id,
                "last_run_at_utc": current_now,
            },
        )
        monitor_deleted = persisted_monitor is None
        updated_monitor = persisted_monitor or monitor

        run_record.run_outcome = "success"
        run_record.audit_id = scoped_bundle.audit_id

        effective_webhook_url = webhook_url or updated_monitor.webhook_url
        if (
            not monitor_deleted
            and updated_monitor.enabled
            and effective_webhook_url is not None
            and diff is not None
            and diff.new_regressions
        ):
            alert = build_regression_alert(
                updated_monitor,
                diff,
                scoped_bundle,
                now=current_now,
            )
            secret, unresolvable_ref = _resolve_webhook_secret(updated_monitor, webhook_secret)
            event_detail: dict[str, object] = {
                "payload": alert.model_dump(mode="json"),
                "webhook_url": effective_webhook_url,
                "signed": bool(secret),
            }
            if updated_monitor.webhook_secret_ref is not None:
                event_detail["webhook_secret_ref"] = updated_monitor.webhook_secret_ref
            if unresolvable_ref:
                run_record.alert_outcome = "failed"
                event_detail["reason"] = (
                    f"webhook_secret_ref '{updated_monitor.webhook_secret_ref}' is not resolvable; "
                    "alert not sent (fail-closed)"
                )
                event_detail["attempts"] = 0
                _record_alert_event(
                    store,
                    monitor.org_id,
                    scoped_bundle.audit_id,
                    "alert.failed",
                    event_detail,
                )
            else:
                delivered, attempts_made = _dispatch_alert_with_retry(
                    effective_webhook_url,
                    alert,
                    signing_secret=secret,
                    client=client,
                    delays=alert_retry_delays,
                )
                if delivered:
                    run_record.alert_outcome = (
                        "delivered_unsigned" if not secret else "delivered"
                    )
                else:
                    run_record.alert_outcome = "failed"
                event_detail["attempts"] = attempts_made
                if not delivered:
                    event_detail["reason"] = "dispatch failed after retries"
                _record_alert_event(
                    store,
                    monitor.org_id,
                    scoped_bundle.audit_id,
                    "alert.delivered" if delivered else "alert.failed",
                    event_detail,
                )

        store.save_monitor_run(run_record)
    except Exception as exc:
        updated_monitor = _record_run_failure(
            store, monitor, run_record, now=current_now, error=str(exc)
        )
        _notify_run_failure(
            store,
            monitor,
            run_record,
            error=str(exc),
            now=current_now,
            webhook_url=webhook_url,
            webhook_secret=webhook_secret,
            client=client,
            delays=alert_retry_delays,
        )
        if propagate_errors:
            raise
        return MonitorRunResult(
            monitor=updated_monitor,
            run_record=run_record,
            error=str(exc),
        )

    return MonitorRunResult(
        monitor=updated_monitor,
        audit=scoped_bundle,
        diff=diff,
        run_record=run_record,
    )


def list_due_monitors(
    store: AuditStore,
    org_id: str,
    *,
    now: datetime | None = None,
) -> list[MonitorSchedule]:
    """Return enabled monitors for org_id whose cadence has elapsed, fully materialized.

    Pages through ``list_monitors_for_org`` before any monitor is executed:
    ``save_monitor`` mutates the ``updated_at_utc`` ordering key, so iterating
    while running would silently skip or reorder monitors.
    """
    current_now = _ensure_utc(now) if now is not None else datetime.now(UTC)
    due: list[MonitorSchedule] = []
    offset = 0
    page_size = 200
    while True:
        page = store.list_monitors_for_org(org_id, limit=page_size, offset=offset)
        if not page:
            break
        for monitor in page:
            if not monitor.enabled:
                continue
            if monitor.last_run_at_utc is not None:
                elapsed = current_now - _ensure_utc(monitor.last_run_at_utc)
                if elapsed < timedelta(hours=monitor.cadence_hours):
                    continue
            due.append(monitor)
        if len(page) < page_size:
            break
        offset += page_size
    return due


def run_due_monitors(
    store: AuditStore,
    org_id: str,
    *,
    scanner: ScannerBackend | None = None,
    synthesizer: ClaudeSynthesizer | None = None,
    now: datetime | None = None,
    webhook_url: str | None = None,
    webhook_secret: str | None = None,
    client: httpx.Client | None = None,
    max_runs: int = 10,
    time_budget_seconds: float = 240.0,
) -> DueMonitorsResult:
    """Execute due monitors with per-monitor isolation and per-invocation bounds.

    ``max_runs`` bounds work per invocation (Cloud Run's request deadline) and
    ``time_budget_seconds`` stops *starting* new monitors once the budget is
    exhausted — an in-flight monitor cannot be preempted, so the budget leaves
    headroom under the platform timeout. Overflow is reported via
    ``truncated``/``remaining_due``. Each monitor is isolated — one failure
    records a failed run row and does not abort the sweep.
    """
    if webhook_url is not None:
        validate_public_url(webhook_url)
    if max_runs < 1:
        raise ValueError("max_runs must be >= 1")

    current_now = _ensure_utc(now) if now is not None else datetime.now(UTC)
    due = list_due_monitors(store, org_id, now=current_now)
    deadline = time.monotonic() + max(0.0, time_budget_seconds)
    results: list[MonitorRunResult] = []
    for monitor in due[:max_runs]:
        if time.monotonic() >= deadline:
            break
        try:
            results.append(
                execute_monitor_run(
                    store,
                    monitor,
                    scanner=scanner,
                    synthesizer=synthesizer,
                    now=current_now,
                    webhook_url=webhook_url,
                    webhook_secret=webhook_secret,
                    client=client,
                )
            )
        except Exception as exc:  # noqa: BLE001 - isolation belt: executor records failures; a bug here must not abort the sweep
            run_record = MonitorRunRecord(
                run_id=f"run-{uuid.uuid4().hex[:12]}",
                org_id=org_id,
                monitor_id=monitor.monitor_id,
                run_at_utc=current_now,
                run_outcome="failed",
                error_detail=str(exc)[:500],
            )
            store.save_monitor_run(run_record)
            results.append(
                MonitorRunResult(monitor=monitor, run_record=run_record, error=str(exc))
            )

    remaining_due = max(0, len(due) - len(results))
    return DueMonitorsResult(
        results=results,
        truncated=remaining_due > 0,
        remaining_due=remaining_due,
    )
