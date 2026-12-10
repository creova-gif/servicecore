from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from servicecore.schemas import (
    AlertOutcome,
    AuditBundle,
    AuditEvent,
    ComponentRegistryEntry,
    CrawlGraph,
    IssuedApiToken,
    MonitorRunRecord,
    MonitorSchedule,
    Playbook,
    PlaybookOutcome,
    Policy,
    PolicyEvaluation,
    RunOutcome,
)

__all__ = [
    "AuditStore",
    "InMemoryAuditStore",
    "SQLiteAuditStore",
    "prune_audits",
    "prune_monitor_runs",
]


class AuditStore(Protocol):
    """Tenant-scoped persistence abstraction for AuditBundle records."""

    def save(self, bundle: AuditBundle) -> None:
        """Persist or overwrite an AuditBundle under its org_id and audit_id."""
        ...

    def get(self, org_id: str, audit_id: str) -> AuditBundle | None:
        """Fetch an AuditBundle strictly scoped to org_id, or None if not found."""
        ...

    def delete_audit(self, org_id: str, audit_id: str) -> bool:
        """Delete an AuditBundle strictly scoped to org_id; return True if deleted."""
        ...

    def list_for_org(self, org_id: str, limit: int = 50, offset: int = 0) -> list[AuditBundle]:
        """List AuditBundles belonging to org_id with pagination."""
        ...

    def save_monitor(self, monitor: MonitorSchedule) -> None:
        """Persist or overwrite a MonitorSchedule under its org_id and monitor_id."""
        ...

    def get_monitor(self, org_id: str, monitor_id: str) -> MonitorSchedule | None:
        """Fetch a MonitorSchedule strictly scoped to org_id, or None if not found."""
        ...

    def list_monitors_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorSchedule]:
        """List MonitorSchedules belonging to org_id with pagination."""
        ...

    def delete_monitor(self, org_id: str, monitor_id: str) -> bool:
        """Delete a MonitorSchedule strictly scoped to org_id; return True if deleted."""
        ...

    def update_monitor(
        self, org_id: str, monitor_id: str, updates: dict[str, object]
    ) -> MonitorSchedule | None:
        """Atomically merge ``updates`` into the freshest stored monitor.

        Returns the merged monitor, or None when the monitor does not exist.
        Prevents get+save races where a concurrent writer's fields are reverted.
        """
        ...

    def save_monitor_run(self, record: MonitorRunRecord) -> None:
        """Persist or overwrite a MonitorRunRecord under its (org_id, run_id) key."""
        ...

    def list_monitor_runs(
        self, org_id: str, monitor_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorRunRecord]:
        """List MonitorRunRecords for a monitor strictly scoped to org_id, newest first."""
        ...

    def count_monitor_runs(
        self,
        org_id: str | None,
        *,
        monitor_id: str | None = None,
        run_outcome: RunOutcome | None = None,
        alert_outcome: AlertOutcome | None = None,
    ) -> int:
        """Count MonitorRunRecords with optional org/monitor/outcome filters (metrics)."""
        ...

    def mark_monitor_runs_pruned(self, org_id: str, audit_id: str) -> int:
        """Tombstone monitor_runs rows whose audit_id was pruned; return count."""
        ...

    def monitor_run_totals(self) -> dict[str, int]:
        """Cumulative monitor-run outcome counters (monotonic; survive row pruning).

        Buckets are ``run:{run_outcome}`` and ``alert:{alert_outcome}`` for
        non-``none`` alert outcomes. These feed the Prometheus counters so they
        must not decrement when ``monitor_runs`` rows are pruned.
        """
        ...

    def delete_monitor_runs_before(self, org_id: str, before: datetime) -> int:
        """Hard-delete monitor_runs rows for org_id older than ``before``; return count."""
        ...

    def try_claim_monitor_run(
        self,
        org_id: str,
        monitor_id: str,
        *,
        claim_token: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        """Atomically claim exclusive run rights for a monitor; True if acquired.

        A claim expires ``ttl_seconds`` after ``now`` so orphaned claims from
        crashed/killed runs self-heal. Only one claim per (org_id, monitor_id)
        may be active at a time across processes sharing the store.
        """
        ...

    def release_monitor_run_claim(
        self, org_id: str, monitor_id: str, *, claim_token: str
    ) -> bool:
        """Release a run claim iff ``claim_token`` still owns it; True if released."""
        ...

    def get_event_by_id(self, event_id: str) -> AuditEvent | None:
        """Fetch an AuditEvent by globally-unique event_id (ops replay), or None."""
        ...

    def record_event(self, event: AuditEvent) -> None:
        """Persist an immutable AuditEvent for an audit."""
        ...

    def list_events(
        self, org_id: str, audit_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[AuditEvent]:
        """List AuditEvents for an audit strictly scoped to org_id in chronological order."""
        ...

    def get_stats(self) -> dict[str, int]:
        """Return aggregate store counts for observability."""
        ...

    def save_playbook(self, playbook: Playbook) -> None:
        """Persist or overwrite a Playbook under its (org_id, playbook_id) key."""
        ...

    def get_playbook(self, org_id: str, playbook_id: str) -> Playbook | None:
        """Fetch a Playbook strictly scoped to org_id, or None if not found."""
        ...

    def list_playbooks_for_org(
        self,
        org_id: str,
        *,
        rule_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Playbook]:
        """List org-authored Playbooks, newest updated first, with pagination."""
        ...

    def delete_playbook(self, org_id: str, playbook_id: str) -> bool:
        """Delete a Playbook strictly scoped to org_id; return True if deleted."""
        ...

    def save_playbook_outcome(self, outcome: PlaybookOutcome) -> None:
        """Persist or overwrite a PlaybookOutcome under its (org_id, outcome_id) key."""
        ...

    def get_playbook_outcome(
        self, org_id: str, outcome_id: str
    ) -> PlaybookOutcome | None:
        """Fetch a PlaybookOutcome strictly scoped to org_id, or None."""
        ...

    def list_playbook_outcomes(
        self,
        org_id: str,
        *,
        playbook_id: str | None = None,
        monitor_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PlaybookOutcome]:
        """List PlaybookOutcomes for org_id, newest applied first, with filters."""
        ...

    def save_policy(self, policy: Policy) -> None:
        """Persist or overwrite a Policy under its (org_id, policy_id) key."""
        ...

    def get_policy(self, org_id: str, policy_id: str) -> Policy | None:
        """Fetch a Policy strictly scoped to org_id, or None if not found."""
        ...

    def list_policies_for_org(
        self,
        org_id: str,
        *,
        enabled_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Policy]:
        """List org Policies, newest updated first, with pagination."""
        ...

    def delete_policy(self, org_id: str, policy_id: str) -> bool:
        """Delete a Policy strictly scoped to org_id; return True if deleted."""
        ...

    def save_policy_evaluation(self, evaluation: PolicyEvaluation) -> None:
        """Persist or overwrite a PolicyEvaluation under its (org_id, evaluation_id) key."""
        ...

    def list_policy_evaluations(
        self,
        org_id: str,
        *,
        policy_id: str | None = None,
        audit_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PolicyEvaluation]:
        """List PolicyEvaluations for org_id, newest first, with filters."""
        ...

    def save_audit_graph(self, graph: CrawlGraph) -> None:
        """Persist or overwrite the CrawlGraph for (org_id, audit_id)."""
        ...

    def get_audit_graph(self, org_id: str, audit_id: str) -> CrawlGraph | None:
        """Fetch the CrawlGraph strictly scoped to org_id, or None if absent."""
        ...

    def save_api_token(self, token: IssuedApiToken) -> None:
        """Persist or overwrite an issued-token record keyed by jti."""
        ...

    def get_api_token(self, jti: str) -> IssuedApiToken | None:
        """Fetch an issued-token record by jti, or None if absent."""
        ...

    def list_api_tokens_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[IssuedApiToken]:
        """List issued-token records for org_id, newest first."""
        ...

    def revoke_api_token(self, jti: str) -> bool:
        """Mark an issued token revoked; returns True if a record was updated."""
        ...

    def get_component_registry_entry(
        self, org_id: str, component_fingerprint: str
    ) -> ComponentRegistryEntry | None:
        """Fetch a persisted component-registry row, or None if absent."""
        ...

    def save_component_registry_entry(self, entry: ComponentRegistryEntry) -> None:
        """Upsert a component-registry row keyed by (org_id, fingerprint)."""
        ...

    def list_component_registry_entries(
        self, org_id: str, limit: int = 500, offset: int = 0
    ) -> list[ComponentRegistryEntry]:
        """List persisted component-registry rows for org_id, newest-seen first."""
        ...


class InMemoryAuditStore:
    """In-memory AuditStore keyed by (org_id, audit_id) for strict tenant isolation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._bundles: dict[tuple[str, str], AuditBundle] = {}
        self._bundle_updated_at: dict[tuple[str, str], datetime] = {}
        self._monitors: dict[tuple[str, str], MonitorSchedule] = {}
        self._monitor_updated_at: dict[tuple[str, str], datetime] = {}
        self._monitor_runs: dict[tuple[str, str], MonitorRunRecord] = {}
        self._monitor_run_totals: dict[str, int] = {}
        self._run_claims: dict[tuple[str, str], tuple[str, datetime]] = {}
        self._events: dict[tuple[str, str], list[AuditEvent]] = {}
        self._playbooks: dict[tuple[str, str], Playbook] = {}
        self._playbook_updated_at: dict[tuple[str, str], datetime] = {}
        self._playbook_outcomes: dict[tuple[str, str], PlaybookOutcome] = {}
        self._policies: dict[tuple[str, str], Policy] = {}
        self._policy_updated_at: dict[tuple[str, str], datetime] = {}
        self._policy_evaluations: dict[tuple[str, str], PolicyEvaluation] = {}
        self._audit_graphs: dict[tuple[str, str], CrawlGraph] = {}
        self._api_tokens: dict[str, IssuedApiToken] = {}
        self._component_registry: dict[tuple[str, str], ComponentRegistryEntry] = {}

    def save(self, bundle: AuditBundle) -> None:
        with self._lock:
            key = (bundle.org_id, bundle.audit_id)
            self._bundles[key] = bundle
            self._bundle_updated_at[key] = datetime.now(UTC)

    def get(self, org_id: str, audit_id: str) -> AuditBundle | None:
        with self._lock:
            return self._bundles.get((org_id, audit_id))

    def delete_audit(self, org_id: str, audit_id: str) -> bool:
        with self._lock:
            key = (org_id, audit_id)
            deleted = self._bundles.pop(key, None) is not None
            if deleted:
                self._bundle_updated_at.pop(key, None)
                self._events.pop(key, None)
            return deleted

    def list_for_org(self, org_id: str, limit: int = 50, offset: int = 0) -> list[AuditBundle]:
        """List AuditBundles for org_id, newest updated first — matches SQLiteAuditStore ordering."""
        with self._lock:
            items = [
                bundle
                for (stored_org_id, _), bundle in self._bundles.items()
                if stored_org_id == org_id
            ]
            items.sort(
                key=lambda b: (
                    -self._bundle_updated_at[(b.org_id, b.audit_id)].timestamp(),
                    b.audit_id,
                )
            )
            return items[offset : offset + limit]

    def save_monitor(self, monitor: MonitorSchedule) -> None:
        with self._lock:
            key = (monitor.org_id, monitor.monitor_id)
            self._monitors[key] = monitor
            self._monitor_updated_at[key] = datetime.now(UTC)

    def get_monitor(self, org_id: str, monitor_id: str) -> MonitorSchedule | None:
        with self._lock:
            return self._monitors.get((org_id, monitor_id))

    def list_monitors_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorSchedule]:
        """List MonitorSchedules for org_id, newest updated first — matches SQLite ordering."""
        with self._lock:
            items = [
                monitor
                for (stored_org_id, _), monitor in self._monitors.items()
                if stored_org_id == org_id
            ]
            items.sort(
                key=lambda m: (
                    -self._monitor_updated_at[(m.org_id, m.monitor_id)].timestamp(),
                    m.monitor_id,
                )
            )
            return items[offset : offset + limit]

    def delete_monitor(self, org_id: str, monitor_id: str) -> bool:
        with self._lock:
            key = (org_id, monitor_id)
            deleted = self._monitors.pop(key, None) is not None
            if deleted:
                self._monitor_updated_at.pop(key, None)
            return deleted

    def update_monitor(
        self, org_id: str, monitor_id: str, updates: dict[str, object]
    ) -> MonitorSchedule | None:
        with self._lock:
            key = (org_id, monitor_id)
            existing = self._monitors.get(key)
            if existing is None:
                return None
            merged = existing.model_copy(update=updates)
            self._monitors[key] = merged
            self._monitor_updated_at[key] = datetime.now(UTC)
            return merged

    def save_monitor_run(self, record: MonitorRunRecord) -> None:
        with self._lock:
            existing = self._monitor_runs.get((record.org_id, record.run_id))
            if existing is not None and existing.pruned and not record.pruned:
                record = record.model_copy(update={"pruned": True})
            self._monitor_runs[(record.org_id, record.run_id)] = record
            self._adjust_monitor_run_totals(existing, record)

    def _adjust_monitor_run_totals(
        self, existing: MonitorRunRecord | None, record: MonitorRunRecord
    ) -> None:
        """Keep cumulative outcome counters in sync with run-row inserts/updates."""
        if existing is None:
            self._bump_monitor_run_total(f"run:{record.run_outcome}")
            if record.alert_outcome != "none":
                self._bump_monitor_run_total(f"alert:{record.alert_outcome}")
            return
        if existing.run_outcome != record.run_outcome:
            self._bump_monitor_run_total(f"run:{existing.run_outcome}", -1)
            self._bump_monitor_run_total(f"run:{record.run_outcome}")
        if existing.alert_outcome != record.alert_outcome:
            if existing.alert_outcome != "none":
                self._bump_monitor_run_total(f"alert:{existing.alert_outcome}", -1)
            if record.alert_outcome != "none":
                self._bump_monitor_run_total(f"alert:{record.alert_outcome}")

    def _bump_monitor_run_total(self, bucket: str, delta: int = 1) -> None:
        total = self._monitor_run_totals.get(bucket, 0) + delta
        if total <= 0:
            self._monitor_run_totals.pop(bucket, None)
        else:
            self._monitor_run_totals[bucket] = total

    def monitor_run_totals(self) -> dict[str, int]:
        with self._lock:
            return dict(self._monitor_run_totals)

    def delete_monitor_runs_before(self, org_id: str, before: datetime) -> int:
        cutoff = _ensure_utc(before)
        with self._lock:
            doomed = [
                key
                for key, record in self._monitor_runs.items()
                if key[0] == org_id and _ensure_utc(record.run_at_utc) < cutoff
            ]
            for key in doomed:
                del self._monitor_runs[key]
            return len(doomed)

    def list_monitor_runs(
        self, org_id: str, monitor_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorRunRecord]:
        with self._lock:
            items = [
                record
                for (stored_org_id, _), record in self._monitor_runs.items()
                if stored_org_id == org_id and record.monitor_id == monitor_id
            ]
            items.sort(key=lambda record: record.run_at_utc, reverse=True)
            return items[offset : offset + limit]

    def count_monitor_runs(
        self,
        org_id: str | None,
        *,
        monitor_id: str | None = None,
        run_outcome: RunOutcome | None = None,
        alert_outcome: AlertOutcome | None = None,
    ) -> int:
        with self._lock:
            return sum(
                1
                for (stored_org_id, _), record in self._monitor_runs.items()
                if (org_id is None or stored_org_id == org_id)
                and (monitor_id is None or record.monitor_id == monitor_id)
                and (run_outcome is None or record.run_outcome == run_outcome)
                and (alert_outcome is None or record.alert_outcome == alert_outcome)
            )

    def mark_monitor_runs_pruned(self, org_id: str, audit_id: str) -> int:
        with self._lock:
            marked = 0
            for (stored_org_id, _), record in self._monitor_runs.items():
                if (
                    stored_org_id == org_id
                    and record.audit_id == audit_id
                    and not record.pruned
                ):
                    record.pruned = True
                    marked += 1
            return marked

    def try_claim_monitor_run(
        self,
        org_id: str,
        monitor_id: str,
        *,
        claim_token: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        reference = now or datetime.now(UTC)
        expires_at = reference.timestamp() + ttl_seconds
        with self._lock:
            existing = self._run_claims.get((org_id, monitor_id))
            if existing is not None and existing[1].timestamp() > reference.timestamp():
                return False
            self._run_claims[(org_id, monitor_id)] = (
                claim_token,
                datetime.fromtimestamp(expires_at, tz=UTC),
            )
            return True

    def release_monitor_run_claim(
        self, org_id: str, monitor_id: str, *, claim_token: str
    ) -> bool:
        with self._lock:
            existing = self._run_claims.get((org_id, monitor_id))
            if existing is None or existing[0] != claim_token:
                return False
            del self._run_claims[(org_id, monitor_id)]
            return True

    def get_event_by_id(self, event_id: str) -> AuditEvent | None:
        with self._lock:
            for events in self._events.values():
                for event in events:
                    if event.event_id == event_id:
                        return event
            return None

    def record_event(self, event: AuditEvent) -> None:
        """Persist an immutable AuditEvent in memory under self._lock."""
        with self._lock:
            self._events.setdefault((event.org_id, event.audit_id), []).append(event)

    def list_events(
        self, org_id: str, audit_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[AuditEvent]:
        """List AuditEvents for an audit strictly scoped to org_id in chronological order."""
        with self._lock:
            items = sorted(
                self._events.get((org_id, audit_id), []),
                key=lambda event: event.created_at_utc,
            )
            return items[offset : offset + limit]

    def get_stats(self) -> dict[str, int]:
        """Return aggregate store counts for observability."""
        with self._lock:
            return {
                "total_audits": len(self._bundles),
                "total_monitors": len(self._monitors),
                "processed_stripe_events": 0,
            }

    def save_playbook(self, playbook: Playbook) -> None:
        with self._lock:
            key = (playbook.org_id, playbook.playbook_id)
            self._playbooks[key] = playbook
            self._playbook_updated_at[key] = datetime.now(UTC)

    def get_playbook(self, org_id: str, playbook_id: str) -> Playbook | None:
        with self._lock:
            return self._playbooks.get((org_id, playbook_id))

    def list_playbooks_for_org(
        self,
        org_id: str,
        *,
        rule_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Playbook]:
        """List org Playbooks, newest updated first — matches SQLite ordering."""
        with self._lock:
            items = [
                playbook
                for (stored_org_id, _), playbook in self._playbooks.items()
                if stored_org_id == org_id
                and (rule_id is None or playbook.rule_id == rule_id)
            ]
            items.sort(
                key=lambda p: (
                    -self._playbook_updated_at[(p.org_id, p.playbook_id)].timestamp(),
                    p.playbook_id,
                )
            )
            return items[offset : offset + limit]

    def delete_playbook(self, org_id: str, playbook_id: str) -> bool:
        with self._lock:
            key = (org_id, playbook_id)
            deleted = self._playbooks.pop(key, None) is not None
            if deleted:
                self._playbook_updated_at.pop(key, None)
            return deleted

    def save_playbook_outcome(self, outcome: PlaybookOutcome) -> None:
        with self._lock:
            self._playbook_outcomes[(outcome.org_id, outcome.outcome_id)] = outcome

    def get_playbook_outcome(
        self, org_id: str, outcome_id: str
    ) -> PlaybookOutcome | None:
        with self._lock:
            return self._playbook_outcomes.get((org_id, outcome_id))

    def list_playbook_outcomes(
        self,
        org_id: str,
        *,
        playbook_id: str | None = None,
        monitor_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PlaybookOutcome]:
        with self._lock:
            items = [
                outcome
                for (stored_org_id, _), outcome in self._playbook_outcomes.items()
                if stored_org_id == org_id
                and (playbook_id is None or outcome.playbook_id == playbook_id)
                and (monitor_id is None or outcome.monitor_id == monitor_id)
                and (statuses is None or outcome.status in statuses)
            ]
            items.sort(
                key=lambda o: (_ensure_utc(o.applied_at_utc), o.outcome_id),
                reverse=True,
            )
            return items[offset : offset + limit]

    def save_policy(self, policy: Policy) -> None:
        with self._lock:
            key = (policy.org_id, policy.policy_id)
            self._policies[key] = policy
            self._policy_updated_at[key] = datetime.now(UTC)

    def get_policy(self, org_id: str, policy_id: str) -> Policy | None:
        with self._lock:
            return self._policies.get((org_id, policy_id))

    def list_policies_for_org(
        self,
        org_id: str,
        *,
        enabled_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Policy]:
        with self._lock:
            items = [
                policy
                for (stored_org_id, _), policy in self._policies.items()
                if stored_org_id == org_id
                and (not enabled_only or policy.enabled)
            ]
            items.sort(
                key=lambda p: (
                    -self._policy_updated_at[(p.org_id, p.policy_id)].timestamp(),
                    p.policy_id,
                )
            )
            return items[offset : offset + limit]

    def delete_policy(self, org_id: str, policy_id: str) -> bool:
        with self._lock:
            key = (org_id, policy_id)
            deleted = self._policies.pop(key, None) is not None
            if deleted:
                self._policy_updated_at.pop(key, None)
            return deleted

    def save_policy_evaluation(self, evaluation: PolicyEvaluation) -> None:
        with self._lock:
            self._policy_evaluations[
                (evaluation.org_id, evaluation.evaluation_id)
            ] = evaluation

    def list_policy_evaluations(
        self,
        org_id: str,
        *,
        policy_id: str | None = None,
        audit_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PolicyEvaluation]:
        with self._lock:
            items = [
                evaluation
                for (stored_org_id, _), evaluation in self._policy_evaluations.items()
                if stored_org_id == org_id
                and (policy_id is None or evaluation.policy_id == policy_id)
                and (audit_id is None or evaluation.audit_id == audit_id)
                and (statuses is None or evaluation.status in statuses)
            ]
            items.sort(
                key=lambda e: (
                    _ensure_utc(e.evaluated_at_utc),
                    e.evaluation_id,
                ),
                reverse=True,
            )
            return items[offset : offset + limit]

    def save_audit_graph(self, graph: CrawlGraph) -> None:
        with self._lock:
            self._audit_graphs[(graph.org_id, graph.audit_id)] = graph

    def get_audit_graph(self, org_id: str, audit_id: str) -> CrawlGraph | None:
        with self._lock:
            return self._audit_graphs.get((org_id, audit_id))

    def save_api_token(self, token: IssuedApiToken) -> None:
        with self._lock:
            self._api_tokens[token.jti] = token

    def get_api_token(self, jti: str) -> IssuedApiToken | None:
        with self._lock:
            return self._api_tokens.get(jti)

    def list_api_tokens_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[IssuedApiToken]:
        with self._lock:
            items = [t for t in self._api_tokens.values() if t.org_id == org_id]
            items.sort(key=lambda t: t.created_at_utc, reverse=True)
            return items[offset : offset + limit]

    def revoke_api_token(self, jti: str) -> bool:
        with self._lock:
            record = self._api_tokens.get(jti)
            if record is None or record.revoked_at_utc is not None:
                return False
            self._api_tokens[jti] = record.model_copy(
                update={"revoked_at_utc": datetime.now(UTC)}
            )
            return True

    def get_component_registry_entry(
        self, org_id: str, component_fingerprint: str
    ) -> ComponentRegistryEntry | None:
        with self._lock:
            return self._component_registry.get((org_id, component_fingerprint))

    def save_component_registry_entry(self, entry: ComponentRegistryEntry) -> None:
        with self._lock:
            self._component_registry[
                (entry.org_id, entry.component_fingerprint)
            ] = entry

    def list_component_registry_entries(
        self, org_id: str, limit: int = 500, offset: int = 0
    ) -> list[ComponentRegistryEntry]:
        with self._lock:
            items = [
                e
                for (stored_org_id, _), e in self._component_registry.items()
                if stored_org_id == org_id
            ]
            items.sort(key=lambda e: e.last_seen_at_utc, reverse=True)
            return items[offset : offset + limit]


class SQLiteAuditStore:
    """SQLite-backed AuditStore with composite (org_id, audit_id) primary key."""

    def __init__(self, db_path: str | os.PathLike[str]) -> None:
        self._db_path = os.fspath(db_path)
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            conn = self._memory_conn
        else:
            conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _close_if_ephemeral(self, conn: sqlite3.Connection) -> None:
        if self._memory_conn is None:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audits (
                            org_id TEXT NOT NULL,
                            audit_id TEXT NOT NULL,
                            updated_at_utc TEXT NOT NULL,
                            bundle_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, audit_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS stripe_events (
                            event_id TEXT PRIMARY KEY,
                            processed_at_utc TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS monitors (
                            org_id TEXT NOT NULL,
                            monitor_id TEXT NOT NULL,
                            updated_at_utc TEXT NOT NULL,
                            monitor_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, monitor_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_events (
                            event_id TEXT PRIMARY KEY,
                            org_id TEXT NOT NULL,
                            audit_id TEXT NOT NULL,
                            created_at_utc TEXT NOT NULL,
                            event_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_audit_events_org_audit_created
                        ON audit_events (org_id, audit_id, created_at_utc)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS monitor_runs (
                            org_id TEXT NOT NULL,
                            run_id TEXT NOT NULL,
                            monitor_id TEXT NOT NULL,
                            audit_id TEXT,
                            run_at_utc TEXT NOT NULL,
                            run_outcome TEXT NOT NULL,
                            alert_outcome TEXT NOT NULL,
                            pruned INTEGER NOT NULL DEFAULT 0,
                            run_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, run_id)
                        )
                        """
                    )
                    run_cols = {
                        row[1]
                        for row in conn.execute("PRAGMA table_info(monitor_runs)").fetchall()
                    }
                    if "audit_id" not in run_cols:
                        conn.execute("ALTER TABLE monitor_runs ADD COLUMN audit_id TEXT")
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_monitor_runs_org_monitor_runat
                        ON monitor_runs (org_id, monitor_id, run_at_utc)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS monitor_run_claims (
                            org_id TEXT NOT NULL,
                            monitor_id TEXT NOT NULL,
                            claim_token TEXT NOT NULL,
                            claimed_at_utc TEXT NOT NULL,
                            expires_at_utc TEXT NOT NULL,
                            PRIMARY KEY (org_id, monitor_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS monitor_run_totals (
                            bucket TEXT PRIMARY KEY,
                            total INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )
                    # Backfill cumulative outcome counters from retained rows.
                    # MAX() keeps totals monotonic: rows pruned after the last
                    # boot leave totals >= the recomputed group-by, which wins.
                    conn.execute(
                        """
                        INSERT INTO monitor_run_totals (bucket, total)
                        SELECT 'run:' || run_outcome, COUNT(*)
                        FROM monitor_runs GROUP BY run_outcome
                        ON CONFLICT(bucket) DO UPDATE SET
                            total = MAX(total, excluded.total)
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO monitor_run_totals (bucket, total)
                        SELECT 'alert:' || alert_outcome, COUNT(*)
                        FROM monitor_runs
                        WHERE alert_outcome != 'none'
                        GROUP BY alert_outcome
                        ON CONFLICT(bucket) DO UPDATE SET
                            total = MAX(total, excluded.total)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS playbooks (
                            org_id TEXT NOT NULL,
                            playbook_id TEXT NOT NULL,
                            rule_id TEXT NOT NULL,
                            enabled INTEGER NOT NULL DEFAULT 1,
                            updated_at_utc TEXT NOT NULL,
                            playbook_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, playbook_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_playbooks_org_rule
                        ON playbooks (org_id, rule_id, enabled)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS playbook_outcomes (
                            org_id TEXT NOT NULL,
                            outcome_id TEXT NOT NULL,
                            playbook_id TEXT NOT NULL,
                            monitor_id TEXT,
                            status TEXT NOT NULL,
                            applied_at_utc TEXT NOT NULL,
                            outcome_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, outcome_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_playbook_outcomes_org_monitor_status
                        ON playbook_outcomes (org_id, monitor_id, status)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS policies (
                            org_id TEXT NOT NULL,
                            policy_id TEXT NOT NULL,
                            name TEXT NOT NULL,
                            enabled INTEGER NOT NULL DEFAULT 1,
                            is_default INTEGER NOT NULL DEFAULT 0,
                            updated_at_utc TEXT NOT NULL,
                            policy_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, policy_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_policies_org_enabled
                        ON policies (org_id, enabled)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS policy_evaluations (
                            org_id TEXT NOT NULL,
                            evaluation_id TEXT NOT NULL,
                            policy_id TEXT NOT NULL,
                            audit_id TEXT NOT NULL,
                            status TEXT NOT NULL,
                            policy_version INTEGER NOT NULL,
                            evaluated_at_utc TEXT NOT NULL,
                            evaluation_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, evaluation_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_policy_evals_org_policy_audit
                        ON policy_evaluations (org_id, policy_id, audit_id)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_graphs (
                            org_id TEXT NOT NULL,
                            audit_id TEXT NOT NULL,
                            graph_json TEXT NOT NULL,
                            created_at_utc TEXT NOT NULL,
                            PRIMARY KEY (org_id, audit_id)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS api_tokens (
                            jti TEXT PRIMARY KEY,
                            org_id TEXT NOT NULL,
                            created_at_utc TEXT NOT NULL,
                            token_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_api_tokens_org
                        ON api_tokens (org_id, created_at_utc)
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS component_registry (
                            org_id TEXT NOT NULL,
                            component_fingerprint TEXT NOT NULL,
                            last_seen_at_utc TEXT NOT NULL,
                            entry_json TEXT NOT NULL,
                            PRIMARY KEY (org_id, component_fingerprint)
                        )
                        """
                    )
            finally:
                self._close_if_ephemeral(conn)

    def save(self, bundle: AuditBundle) -> None:
        """Persist or overwrite an AuditBundle under its (org_id, audit_id) key."""
        updated_at_utc = datetime.now(UTC).isoformat()
        bundle_json = bundle.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO audits (org_id, audit_id, updated_at_utc, bundle_json)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(org_id, audit_id) DO UPDATE SET
                            updated_at_utc = excluded.updated_at_utc,
                            bundle_json = excluded.bundle_json
                        """,
                        (bundle.org_id, bundle.audit_id, updated_at_utc, bundle_json),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get(self, org_id: str, audit_id: str) -> AuditBundle | None:
        """Fetch an AuditBundle strictly scoped to org_id, or None if not found."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT bundle_json FROM audits WHERE org_id = ? AND audit_id = ?",
                    (org_id, audit_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return AuditBundle.model_validate_json(row[0])

    def delete_audit(self, org_id: str, audit_id: str) -> bool:
        """Delete an AuditBundle strictly scoped to org_id; return True if deleted."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "DELETE FROM audits WHERE org_id = ? AND audit_id = ?",
                        (org_id, audit_id),
                    )
                    if cursor.rowcount == 0:
                        return False
                    conn.execute(
                        "DELETE FROM audit_events WHERE org_id = ? AND audit_id = ?",
                        (org_id, audit_id),
                    )
                    return True
            finally:
                self._close_if_ephemeral(conn)

    def list_for_org(self, org_id: str, limit: int = 50, offset: int = 0) -> list[AuditBundle]:
        """List AuditBundles belonging to org_id, newest updated first, with pagination."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT bundle_json FROM audits
                    WHERE org_id = ?
                    ORDER BY updated_at_utc DESC, audit_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [AuditBundle.model_validate_json(row[0]) for row in rows]

    def record_stripe_event(self, event_id: str) -> bool:
        """Record a processed Stripe event_id; return True if new, False if duplicate."""
        processed_at_utc = datetime.now(UTC).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        """
                        INSERT OR IGNORE INTO stripe_events (event_id, processed_at_utc)
                        VALUES (?, ?)
                        """,
                        (event_id, processed_at_utc),
                    )
                    return cursor.rowcount == 1
            finally:
                self._close_if_ephemeral(conn)

    def save_monitor(self, monitor: MonitorSchedule) -> None:
        """Persist or overwrite a MonitorSchedule under its (org_id, monitor_id) key."""
        updated_at_utc = datetime.now(UTC).isoformat()
        monitor_json = monitor.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO monitors (org_id, monitor_id, updated_at_utc, monitor_json)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(org_id, monitor_id) DO UPDATE SET
                            updated_at_utc = excluded.updated_at_utc,
                            monitor_json = excluded.monitor_json
                        """,
                        (monitor.org_id, monitor.monitor_id, updated_at_utc, monitor_json),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_monitor(self, org_id: str, monitor_id: str) -> MonitorSchedule | None:
        """Fetch a MonitorSchedule strictly scoped to org_id, or None if not found."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT monitor_json FROM monitors WHERE org_id = ? AND monitor_id = ?",
                    (org_id, monitor_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return MonitorSchedule.model_validate_json(row[0])

    def update_monitor(
        self, org_id: str, monitor_id: str, updates: dict[str, object]
    ) -> MonitorSchedule | None:
        """Atomically merge ``updates`` into the freshest stored monitor row."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    row = conn.execute(
                        "SELECT monitor_json FROM monitors WHERE org_id = ? AND monitor_id = ?",
                        (org_id, monitor_id),
                    ).fetchone()
                    if row is None:
                        return None
                    merged = MonitorSchedule.model_validate_json(row[0]).model_copy(
                        update=updates
                    )
                    conn.execute(
                        """
                        UPDATE monitors
                        SET updated_at_utc = ?, monitor_json = ?
                        WHERE org_id = ? AND monitor_id = ?
                        """,
                        (
                            datetime.now(UTC).isoformat(),
                            merged.model_dump_json(),
                            org_id,
                            monitor_id,
                        ),
                    )
                    return merged
            finally:
                self._close_if_ephemeral(conn)

    def list_monitors_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorSchedule]:
        """List MonitorSchedules belonging to org_id, newest updated first, with pagination."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT monitor_json FROM monitors
                    WHERE org_id = ?
                    ORDER BY updated_at_utc DESC, monitor_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [MonitorSchedule.model_validate_json(row[0]) for row in rows]

    def delete_monitor(self, org_id: str, monitor_id: str) -> bool:
        """Delete a MonitorSchedule strictly scoped to org_id; return True if deleted."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "DELETE FROM monitors WHERE org_id = ? AND monitor_id = ?",
                        (org_id, monitor_id),
                    )
                    return cursor.rowcount > 0
            finally:
                self._close_if_ephemeral(conn)

    def save_monitor_run(self, record: MonitorRunRecord) -> None:
        """Persist or overwrite a MonitorRunRecord under its (org_id, run_id) key."""
        run_at_utc = record.run_at_utc.isoformat()
        run_json = record.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    previous = conn.execute(
                        """
                        SELECT run_outcome, alert_outcome FROM monitor_runs
                        WHERE org_id = ? AND run_id = ?
                        """,
                        (record.org_id, record.run_id),
                    ).fetchone()
                    conn.execute(
                        """
                        INSERT INTO monitor_runs (
                            org_id, run_id, monitor_id, audit_id, run_at_utc,
                            run_outcome, alert_outcome, pruned, run_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, run_id) DO UPDATE SET
                            monitor_id = excluded.monitor_id,
                            audit_id = excluded.audit_id,
                            run_at_utc = excluded.run_at_utc,
                            run_outcome = excluded.run_outcome,
                            alert_outcome = excluded.alert_outcome,
                            pruned = monitor_runs.pruned OR excluded.pruned,
                            run_json = excluded.run_json
                        """,
                        (
                            record.org_id,
                            record.run_id,
                            record.monitor_id,
                            record.audit_id,
                            run_at_utc,
                            record.run_outcome,
                            record.alert_outcome,
                            1 if record.pruned else 0,
                            run_json,
                        ),
                    )
                    self._adjust_monitor_run_totals(conn, record, previous)
            finally:
                self._close_if_ephemeral(conn)

    @staticmethod
    def _adjust_monitor_run_totals(
        conn: sqlite3.Connection,
        record: MonitorRunRecord,
        previous: tuple[str, str] | None,
    ) -> None:
        """Keep cumulative outcome counters in sync with run-row inserts/updates."""
        deltas: list[tuple[str, int]] = []
        if previous is None:
            deltas.append((f"run:{record.run_outcome}", 1))
            if record.alert_outcome != "none":
                deltas.append((f"alert:{record.alert_outcome}", 1))
        else:
            prev_run, prev_alert = previous
            if prev_run != record.run_outcome:
                deltas.append((f"run:{prev_run}", -1))
                deltas.append((f"run:{record.run_outcome}", 1))
            if prev_alert != record.alert_outcome:
                if prev_alert != "none":
                    deltas.append((f"alert:{prev_alert}", -1))
                if record.alert_outcome != "none":
                    deltas.append((f"alert:{record.alert_outcome}", 1))
        for bucket, delta in deltas:
            conn.execute(
                """
                INSERT INTO monitor_run_totals (bucket, total)
                VALUES (?, ?)
                ON CONFLICT(bucket) DO UPDATE SET
                    total = MAX(0, monitor_run_totals.total + excluded.total)
                """,
                (bucket, delta),
            )

    def list_monitor_runs(
        self, org_id: str, monitor_id: str, limit: int = 50, offset: int = 0
    ) -> list[MonitorRunRecord]:
        """List MonitorRunRecords for a monitor strictly scoped to org_id, newest first."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT run_json, pruned FROM monitor_runs
                    WHERE org_id = ? AND monitor_id = ?
                    ORDER BY run_at_utc DESC, run_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, monitor_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        records = [MonitorRunRecord.model_validate_json(row[0]) for row in rows]
        for record, row in zip(records, rows, strict=True):
            record.pruned = bool(row[1])
        return records

    def count_monitor_runs(
        self,
        org_id: str | None,
        *,
        monitor_id: str | None = None,
        run_outcome: RunOutcome | None = None,
        alert_outcome: AlertOutcome | None = None,
    ) -> int:
        """Count MonitorRunRecords with optional org/monitor/outcome filters (metrics)."""
        clauses: list[str] = []
        params: list[object] = []
        if org_id is not None:
            clauses.append("org_id = ?")
            params.append(org_id)
        if monitor_id is not None:
            clauses.append("monitor_id = ?")
            params.append(monitor_id)
        if run_outcome is not None:
            clauses.append("run_outcome = ?")
            params.append(run_outcome)
        if alert_outcome is not None:
            clauses.append("alert_outcome = ?")
            params.append(alert_outcome)
        with self._lock:
            conn = self._connect()
            try:
                where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                row = conn.execute(
                    f"SELECT COUNT(*) FROM monitor_runs {where_clause}",
                    params,
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        return int(row[0])

    def mark_monitor_runs_pruned(self, org_id: str, audit_id: str) -> int:
        """Tombstone monitor_runs rows whose audit_id was pruned; return count."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        """
                        UPDATE monitor_runs SET pruned = 1
                        WHERE org_id = ? AND audit_id = ? AND pruned = 0
                        """,
                        (org_id, audit_id),
                    )
                    return cursor.rowcount
            finally:
                self._close_if_ephemeral(conn)

    def monitor_run_totals(self) -> dict[str, int]:
        """Cumulative monitor-run outcome counters (monotonic; survive pruning)."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT bucket, total FROM monitor_run_totals"
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return {str(bucket): int(total) for bucket, total in rows}

    def delete_monitor_runs_before(self, org_id: str, before: datetime) -> int:
        """Hard-delete monitor_runs rows for org_id older than ``before``."""
        cutoff = _ensure_utc(before).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        """
                        DELETE FROM monitor_runs
                        WHERE org_id = ? AND run_at_utc < ?
                        """,
                        (org_id, cutoff),
                    )
                    return cursor.rowcount
            finally:
                self._close_if_ephemeral(conn)

    def try_claim_monitor_run(
        self,
        org_id: str,
        monitor_id: str,
        *,
        claim_token: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        """Atomically claim exclusive run rights; single-statement upsert guarded by expiry."""
        reference = _ensure_utc(now) if now is not None else datetime.now(UTC)
        now_iso = reference.isoformat()
        expires_at = datetime.fromtimestamp(
            reference.timestamp() + ttl_seconds, tz=UTC
        ).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        """
                        INSERT INTO monitor_run_claims (
                            org_id, monitor_id, claim_token,
                            claimed_at_utc, expires_at_utc
                        )
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, monitor_id) DO UPDATE SET
                            claim_token = excluded.claim_token,
                            claimed_at_utc = excluded.claimed_at_utc,
                            expires_at_utc = excluded.expires_at_utc
                        WHERE monitor_run_claims.expires_at_utc <= ?
                        """,
                        (
                            org_id,
                            monitor_id,
                            claim_token,
                            now_iso,
                            expires_at,
                            now_iso,
                        ),
                    )
                    return cursor.rowcount == 1
            finally:
                self._close_if_ephemeral(conn)

    def release_monitor_run_claim(
        self, org_id: str, monitor_id: str, *, claim_token: str
    ) -> bool:
        """Release a run claim iff claim_token still owns it."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        """
                        DELETE FROM monitor_run_claims
                        WHERE org_id = ? AND monitor_id = ? AND claim_token = ?
                        """,
                        (org_id, monitor_id, claim_token),
                    )
                    return cursor.rowcount > 0
            finally:
                self._close_if_ephemeral(conn)

    def get_event_by_id(self, event_id: str) -> AuditEvent | None:
        """Fetch an AuditEvent by globally-unique event_id (ops replay), or None."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT event_json FROM audit_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return AuditEvent.model_validate_json(row[0])

    def record_event(self, event: AuditEvent) -> None:
        """Persist an immutable AuditEvent in SQLite."""
        created_at_utc = event.created_at_utc.isoformat()
        event_json = event.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO audit_events (
                            event_id, org_id, audit_id, created_at_utc, event_json
                        )
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (event.event_id, event.org_id, event.audit_id, created_at_utc, event_json),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def list_events(
        self, org_id: str, audit_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[AuditEvent]:
        """List AuditEvents for an audit strictly scoped to org_id in chronological order."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT event_json FROM audit_events
                    WHERE org_id = ? AND audit_id = ?
                    ORDER BY created_at_utc ASC, rowid ASC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, audit_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [AuditEvent.model_validate_json(row[0]) for row in rows]

    def get_stats(self) -> dict[str, int]:
        """Return aggregate store counts for observability."""
        with self._lock:
            conn = self._connect()
            try:
                total_audits = int(conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0])
                total_monitors = int(conn.execute("SELECT COUNT(*) FROM monitors").fetchone()[0])
                processed_stripe_events = int(
                    conn.execute("SELECT COUNT(*) FROM stripe_events").fetchone()[0]
                )
            finally:
                self._close_if_ephemeral(conn)
        return {
            "total_audits": total_audits,
            "total_monitors": total_monitors,
            "processed_stripe_events": processed_stripe_events,
        }

    def save_playbook(self, playbook: Playbook) -> None:
        """Persist or overwrite a Playbook under its (org_id, playbook_id) key."""
        updated_at_utc = datetime.now(UTC).isoformat()
        playbook_json = playbook.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO playbooks (
                            org_id, playbook_id, rule_id, enabled,
                            updated_at_utc, playbook_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, playbook_id) DO UPDATE SET
                            rule_id = excluded.rule_id,
                            enabled = excluded.enabled,
                            updated_at_utc = excluded.updated_at_utc,
                            playbook_json = excluded.playbook_json
                        """,
                        (
                            playbook.org_id,
                            playbook.playbook_id,
                            playbook.rule_id,
                            1 if playbook.enabled else 0,
                            updated_at_utc,
                            playbook_json,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_playbook(self, org_id: str, playbook_id: str) -> Playbook | None:
        """Fetch a Playbook strictly scoped to org_id, or None if not found."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT playbook_json FROM playbooks WHERE org_id = ? AND playbook_id = ?",
                    (org_id, playbook_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return Playbook.model_validate_json(row[0])

    def list_playbooks_for_org(
        self,
        org_id: str,
        *,
        rule_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Playbook]:
        """List org Playbooks, newest updated first, with pagination."""
        clauses = ["org_id = ?"]
        params: list[object] = [org_id]
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT playbook_json FROM playbooks
                    WHERE {' AND '.join(clauses)}
                    ORDER BY updated_at_utc DESC, playbook_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, limit, offset],
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [Playbook.model_validate_json(row[0]) for row in rows]

    def delete_playbook(self, org_id: str, playbook_id: str) -> bool:
        """Delete a Playbook strictly scoped to org_id; return True if deleted."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "DELETE FROM playbooks WHERE org_id = ? AND playbook_id = ?",
                        (org_id, playbook_id),
                    )
                    return cursor.rowcount > 0
            finally:
                self._close_if_ephemeral(conn)

    def save_playbook_outcome(self, outcome: PlaybookOutcome) -> None:
        """Persist or overwrite a PlaybookOutcome under its (org_id, outcome_id) key."""
        applied_at_utc = _ensure_utc(outcome.applied_at_utc).isoformat()
        outcome_json = outcome.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO playbook_outcomes (
                            org_id, outcome_id, playbook_id, monitor_id,
                            status, applied_at_utc, outcome_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, outcome_id) DO UPDATE SET
                            playbook_id = excluded.playbook_id,
                            monitor_id = excluded.monitor_id,
                            status = excluded.status,
                            applied_at_utc = excluded.applied_at_utc,
                            outcome_json = excluded.outcome_json
                        """,
                        (
                            outcome.org_id,
                            outcome.outcome_id,
                            outcome.playbook_id,
                            outcome.monitor_id,
                            outcome.status,
                            applied_at_utc,
                            outcome_json,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_playbook_outcome(
        self, org_id: str, outcome_id: str
    ) -> PlaybookOutcome | None:
        """Fetch a PlaybookOutcome strictly scoped to org_id, or None."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT outcome_json FROM playbook_outcomes WHERE org_id = ? AND outcome_id = ?",
                    (org_id, outcome_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return PlaybookOutcome.model_validate_json(row[0])

    def list_playbook_outcomes(
        self,
        org_id: str,
        *,
        playbook_id: str | None = None,
        monitor_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PlaybookOutcome]:
        """List PlaybookOutcomes for org_id, newest applied first, with filters."""
        clauses = ["org_id = ?"]
        params: list[object] = [org_id]
        if playbook_id is not None:
            clauses.append("playbook_id = ?")
            params.append(playbook_id)
        if monitor_id is not None:
            clauses.append("monitor_id = ?")
            params.append(monitor_id)
        if statuses is not None:
            placeholders = ", ".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(statuses)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT outcome_json FROM playbook_outcomes
                    WHERE {' AND '.join(clauses)}
                    ORDER BY applied_at_utc DESC, outcome_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, limit, offset],
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [PlaybookOutcome.model_validate_json(row[0]) for row in rows]

    def save_policy(self, policy: Policy) -> None:
        """Persist or overwrite a Policy under its (org_id, policy_id) key."""
        updated_at_utc = datetime.now(UTC).isoformat()
        policy_json = policy.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO policies (
                            org_id, policy_id, name, enabled, is_default,
                            updated_at_utc, policy_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, policy_id) DO UPDATE SET
                            name = excluded.name,
                            enabled = excluded.enabled,
                            is_default = excluded.is_default,
                            updated_at_utc = excluded.updated_at_utc,
                            policy_json = excluded.policy_json
                        """,
                        (
                            policy.org_id,
                            policy.policy_id,
                            policy.name,
                            1 if policy.enabled else 0,
                            1 if policy.is_default else 0,
                            updated_at_utc,
                            policy_json,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_policy(self, org_id: str, policy_id: str) -> Policy | None:
        """Fetch a Policy strictly scoped to org_id, or None if not found."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT policy_json FROM policies WHERE org_id = ? AND policy_id = ?",
                    (org_id, policy_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return Policy.model_validate_json(row[0])

    def list_policies_for_org(
        self,
        org_id: str,
        *,
        enabled_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Policy]:
        """List org Policies, newest updated first, with pagination."""
        clauses = ["org_id = ?"]
        params: list[object] = [org_id]
        if enabled_only:
            clauses.append("enabled = 1")
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT policy_json FROM policies
                    WHERE {' AND '.join(clauses)}
                    ORDER BY updated_at_utc DESC, policy_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, limit, offset],
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [Policy.model_validate_json(row[0]) for row in rows]

    def delete_policy(self, org_id: str, policy_id: str) -> bool:
        """Delete a Policy strictly scoped to org_id; return True if deleted."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cursor = conn.execute(
                        "DELETE FROM policies WHERE org_id = ? AND policy_id = ?",
                        (org_id, policy_id),
                    )
                    return cursor.rowcount > 0
            finally:
                self._close_if_ephemeral(conn)

    def save_policy_evaluation(self, evaluation: PolicyEvaluation) -> None:
        """Persist or overwrite a PolicyEvaluation under its (org_id, evaluation_id) key."""
        evaluated_at_utc = _ensure_utc(evaluation.evaluated_at_utc).isoformat()
        evaluation_json = evaluation.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO policy_evaluations (
                            org_id, evaluation_id, policy_id, audit_id,
                            status, policy_version, evaluated_at_utc,
                            evaluation_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(org_id, evaluation_id) DO UPDATE SET
                            policy_id = excluded.policy_id,
                            audit_id = excluded.audit_id,
                            status = excluded.status,
                            policy_version = excluded.policy_version,
                            evaluated_at_utc = excluded.evaluated_at_utc,
                            evaluation_json = excluded.evaluation_json
                        """,
                        (
                            evaluation.org_id,
                            evaluation.evaluation_id,
                            evaluation.policy_id,
                            evaluation.audit_id,
                            evaluation.status,
                            evaluation.policy_version,
                            evaluated_at_utc,
                            evaluation_json,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def list_policy_evaluations(
        self,
        org_id: str,
        *,
        policy_id: str | None = None,
        audit_id: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PolicyEvaluation]:
        """List PolicyEvaluations for org_id, newest first, with filters."""
        clauses = ["org_id = ?"]
        params: list[object] = [org_id]
        if policy_id is not None:
            clauses.append("policy_id = ?")
            params.append(policy_id)
        if audit_id is not None:
            clauses.append("audit_id = ?")
            params.append(audit_id)
        if statuses is not None:
            placeholders = ", ".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(statuses)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT evaluation_json FROM policy_evaluations
                    WHERE {' AND '.join(clauses)}
                    ORDER BY evaluated_at_utc DESC, evaluation_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, limit, offset],
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [PolicyEvaluation.model_validate_json(row[0]) for row in rows]

    def save_audit_graph(self, graph: CrawlGraph) -> None:
        """Persist or overwrite the CrawlGraph for (org_id, audit_id)."""
        graph_json = graph.model_dump_json()
        created_at_utc = _ensure_utc(graph.crawled_at_utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO audit_graphs (
                            org_id, audit_id, graph_json, created_at_utc
                        )
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(org_id, audit_id) DO UPDATE SET
                            graph_json = excluded.graph_json,
                            created_at_utc = excluded.created_at_utc
                        """,
                        (
                            graph.org_id,
                            graph.audit_id,
                            graph_json,
                            created_at_utc,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_audit_graph(self, org_id: str, audit_id: str) -> CrawlGraph | None:
        """Fetch the CrawlGraph strictly scoped to org_id, or None if absent."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT graph_json FROM audit_graphs WHERE org_id = ? AND audit_id = ?",
                    (org_id, audit_id),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return CrawlGraph.model_validate_json(row[0])

    def save_api_token(self, token: IssuedApiToken) -> None:
        """Persist or overwrite an issued-token record keyed by jti."""
        token_json = token.model_dump_json()
        created_at_utc = _ensure_utc(token.created_at_utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO api_tokens (jti, org_id, created_at_utc, token_json)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(jti) DO UPDATE SET
                            org_id = excluded.org_id,
                            created_at_utc = excluded.created_at_utc,
                            token_json = excluded.token_json
                        """,
                        (token.jti, token.org_id, created_at_utc, token_json),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def get_api_token(self, jti: str) -> IssuedApiToken | None:
        """Fetch an issued-token record by jti, or None if absent."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT token_json FROM api_tokens WHERE jti = ?", (jti,)
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return IssuedApiToken.model_validate_json(row[0])

    def list_api_tokens_for_org(
        self, org_id: str, limit: int = 50, offset: int = 0
    ) -> list[IssuedApiToken]:
        """List issued-token records for org_id, newest first."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT token_json FROM api_tokens
                    WHERE org_id = ?
                    ORDER BY created_at_utc DESC, jti DESC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [IssuedApiToken.model_validate_json(row[0]) for row in rows]

    def revoke_api_token(self, jti: str) -> bool:
        """Mark an issued token revoked; returns True if a record was updated."""
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    row = conn.execute(
                        "SELECT token_json FROM api_tokens WHERE jti = ?", (jti,)
                    ).fetchone()
                    if row is None:
                        return False
                    record = IssuedApiToken.model_validate_json(row[0])
                    if record.revoked_at_utc is not None:
                        return False
                    revoked = record.model_copy(
                        update={"revoked_at_utc": datetime.now(UTC)}
                    )
                    conn.execute(
                        """
                        UPDATE api_tokens
                        SET token_json = ?, created_at_utc = ?
                        WHERE jti = ?
                        """,
                        (
                            revoked.model_dump_json(),
                            _ensure_utc(revoked.created_at_utc).isoformat(),
                            jti,
                        ),
                    )
                    return True
            finally:
                self._close_if_ephemeral(conn)

    def get_component_registry_entry(
        self, org_id: str, component_fingerprint: str
    ) -> ComponentRegistryEntry | None:
        """Fetch a persisted component-registry row, or None if absent."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT entry_json FROM component_registry
                    WHERE org_id = ? AND component_fingerprint = ?
                    """,
                    (org_id, component_fingerprint),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if row is None:
            return None
        return ComponentRegistryEntry.model_validate_json(row[0])

    def save_component_registry_entry(self, entry: ComponentRegistryEntry) -> None:
        """Upsert a component-registry row keyed by (org_id, fingerprint)."""
        entry_json = entry.model_dump_json()
        last_seen = _ensure_utc(entry.last_seen_at_utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO component_registry (
                            org_id, component_fingerprint, last_seen_at_utc, entry_json
                        )
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(org_id, component_fingerprint) DO UPDATE SET
                            last_seen_at_utc = excluded.last_seen_at_utc,
                            entry_json = excluded.entry_json
                        """,
                        (
                            entry.org_id,
                            entry.component_fingerprint,
                            last_seen,
                            entry_json,
                        ),
                    )
            finally:
                self._close_if_ephemeral(conn)

    def list_component_registry_entries(
        self, org_id: str, limit: int = 500, offset: int = 0
    ) -> list[ComponentRegistryEntry]:
        """List persisted component-registry rows for org_id, newest-seen first."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT entry_json FROM component_registry
                    WHERE org_id = ?
                    ORDER BY last_seen_at_utc DESC, component_fingerprint ASC
                    LIMIT ? OFFSET ?
                    """,
                    (org_id, limit, offset),
                ).fetchall()
            finally:
                self._close_if_ephemeral(conn)
        return [ComponentRegistryEntry.model_validate_json(row[0]) for row in rows]

    def backup(self, dest_path: Path | str) -> Path:
        """Create an online SQLite backup at dest_path and verify its integrity."""
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            src_conn = self._connect()
            dst_conn: sqlite3.Connection | None = None
            try:
                dst_conn = sqlite3.connect(dest)
                src_conn.backup(dst_conn)
                integrity = dst_conn.execute("PRAGMA integrity_check;").fetchone()
                if integrity != ("ok",):
                    raise RuntimeError(f"SQLite backup integrity check failed: {integrity!r}")
            finally:
                if dst_conn is not None:
                    dst_conn.close()
                self._close_if_ephemeral(src_conn)
        return dest


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def prune_audits(
    store: AuditStore,
    org_id: str,
    older_than: datetime,
    *,
    on_audit_deleted: Callable[[AuditBundle], None] | None = None,
) -> dict[str, int]:
    """Delete unsigned, unreferenced audits created before ``older_than``.

    An audit is prunable only when ALL of these hold:
    - ``bundle.created_at_utc`` is older than the cutoff
    - ``bundle.evidence_digest is None`` (unsigned — signed bundles are evidence)
    - no monitor in the org references it via ``baseline_audit_id``

    Deletion reuses ``delete_audit`` (cascades audit_events) and tombstones
    ``monitor_runs.pruned`` for run rows pointing at the deleted audit.
    Candidates are fully materialized before any deletion so pagination is
    not disturbed mid-sweep. ``on_audit_deleted`` (e.g. component-registry
    cleanup) runs once per deleted bundle.
    """
    cutoff = _ensure_utc(older_than)

    candidates: list[AuditBundle] = []
    offset = 0
    page_size = 200
    while True:
        page = store.list_for_org(org_id, limit=page_size, offset=offset)
        if not page:
            break
        candidates.extend(page)
        if len(page) < page_size:
            break
        offset += page_size

    referenced: set[str] = set()
    offset = 0
    while True:
        monitor_page = store.list_monitors_for_org(org_id, limit=page_size, offset=offset)
        if not monitor_page:
            break
        for monitor in monitor_page:
            if monitor.baseline_audit_id is not None:
                referenced.add(monitor.baseline_audit_id)
        if len(monitor_page) < page_size:
            break
        offset += page_size

    stats = {"deleted": 0, "skipped_recent": 0, "skipped_signed": 0, "skipped_referenced": 0}
    for bundle in candidates:
        if _ensure_utc(bundle.created_at_utc) >= cutoff:
            stats["skipped_recent"] += 1
            continue
        if bundle.evidence_digest is not None:
            stats["skipped_signed"] += 1
            continue
        if bundle.audit_id in referenced:
            stats["skipped_referenced"] += 1
            continue
        store.delete_audit(org_id, bundle.audit_id)
        store.mark_monitor_runs_pruned(org_id, bundle.audit_id)
        if on_audit_deleted is not None:
            on_audit_deleted(bundle)
        stats["deleted"] += 1
    return stats


def prune_monitor_runs(
    store: AuditStore,
    org_id: str,
    older_than: datetime,
) -> dict[str, int]:
    """Hard-delete monitor_runs rows for ``org_id`` older than ``older_than``.

    Run rows are operational telemetry, not evidence — signed audit bundles
    and their ``monitor_runs.pruned`` tombstone semantics are unaffected.
    Outcome counters live in ``monitor_run_totals`` and are monotonic, so
    pruning rows does not decrement ``servicecore_monitor_runs_total``.
    Incident history derived from run records is bounded to the retention
    window by design.
    """
    cutoff = _ensure_utc(older_than)
    deleted = store.delete_monitor_runs_before(org_id, cutoff)
    return {"deleted": deleted}
