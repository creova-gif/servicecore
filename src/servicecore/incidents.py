"""Incident history derivation for the Service Operational Intelligence layer.

A "regression episode" opens when a monitor run reports new regressions and
closes when a subsequent run reports fixes. Episodes are derived from durable
MonitorRunRecords — no separate incident table — so history is reconstructable
and consistent with /ops/metrics recovery-time pairing.

Approximation notes (documented for API consumers):
- ``fixed_count > 0`` resolves the open episode; per-finding attribution is not
  available in run records, so a run that fixes one regression while introducing
  another closes the prior episode and opens a new one.
- Regressions introduced while an episode is already open accumulate into that
  episode rather than spawning parallel incidents.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from servicecore.schemas import MonitorRunRecord, MonitorSchedule

IncidentStatus = Literal["open", "resolved"]


class IncidentRecord(BaseModel):
    """A derived regression episode for one monitor target."""

    incident_id: str = Field(min_length=1)
    monitor_id: str = Field(min_length=1)
    org_id: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    status: IncidentStatus
    opened_at_utc: datetime
    opened_run_id: str = Field(min_length=1)
    resolved_at_utc: datetime | None = None
    new_regressions: int = Field(ge=0)
    fixed_count: int = Field(ge=0)
    duration_hours: float | None = Field(default=None, ge=0.0)


@dataclass
class _OpenEpisode:
    opened_at_utc: datetime
    opened_run_id: str
    new_regressions: int


def derive_incidents(
    monitors: list[MonitorSchedule],
    runs_by_monitor: dict[str, list[MonitorRunRecord]],
    *,
    now: datetime | None = None,
) -> list[IncidentRecord]:
    """Derive incident episodes per monitor from run records.

    ``runs_by_monitor`` values may be in any order; they are sorted
    chronologically internally. Returns episodes sorted by ``opened_at_utc``
    descending (newest first).
    """
    reference_now = now or datetime.now(UTC)
    incidents: list[IncidentRecord] = []
    for monitor in monitors:
        runs = sorted(
            runs_by_monitor.get(monitor.monitor_id, []),
            key=lambda run: run.run_at_utc,
        )
        open_episode: _OpenEpisode | None = None
        for run in runs:
            if open_episode is not None and (run.fixed_count or 0) > 0:
                incidents.append(
                    IncidentRecord(
                        incident_id=(
                            f"{monitor.monitor_id}:{open_episode.opened_run_id}"
                        ),
                        monitor_id=monitor.monitor_id,
                        org_id=monitor.org_id,
                        target_url=monitor.target_url,
                        status="resolved",
                        opened_at_utc=open_episode.opened_at_utc,
                        opened_run_id=open_episode.opened_run_id,
                        resolved_at_utc=run.run_at_utc,
                        new_regressions=open_episode.new_regressions,
                        fixed_count=run.fixed_count or 0,
                        duration_hours=max(
                            0.0,
                            (run.run_at_utc - open_episode.opened_at_utc)
                            .total_seconds()
                            / 3600.0,
                        ),
                    )
                )
                open_episode = None
            if (run.new_regressions_count or 0) > 0:
                if open_episode is None:
                    open_episode = _OpenEpisode(
                        opened_at_utc=run.run_at_utc,
                        opened_run_id=run.run_id,
                        new_regressions=run.new_regressions_count or 0,
                    )
                else:
                    open_episode.new_regressions += run.new_regressions_count or 0
        if open_episode is not None:
            incidents.append(
                IncidentRecord(
                    incident_id=(
                        f"{monitor.monitor_id}:{open_episode.opened_run_id}"
                    ),
                    monitor_id=monitor.monitor_id,
                    org_id=monitor.org_id,
                    target_url=monitor.target_url,
                    status="open",
                    opened_at_utc=open_episode.opened_at_utc,
                    opened_run_id=open_episode.opened_run_id,
                    resolved_at_utc=None,
                    new_regressions=open_episode.new_regressions,
                    fixed_count=0,
                    duration_hours=max(
                        0.0,
                        (reference_now - open_episode.opened_at_utc)
                        .total_seconds()
                        / 3600.0,
                    ),
                )
            )
    incidents.sort(key=lambda incident: incident.opened_at_utc, reverse=True)
    return incidents
