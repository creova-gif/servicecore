from __future__ import annotations

from datetime import UTC, datetime, timedelta

from servicecore.incidents import derive_incidents
from servicecore.schemas import MonitorRunRecord, MonitorSchedule, RunOutcome

_BASE = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def _monitor(monitor_id: str = "mon-1") -> MonitorSchedule:
    return MonitorSchedule(
        monitor_id=monitor_id,
        org_id="org-a",
        target_url="https://example.com",
        cadence_hours=24,
    )


def _run(
    run_id: str,
    *,
    hours_offset: float = 0.0,
    new_regressions: int | None = None,
    fixed: int | None = None,
    outcome: RunOutcome = "success",
) -> MonitorRunRecord:
    return MonitorRunRecord(
        run_id=run_id,
        org_id="org-a",
        monitor_id="mon-1",
        run_at_utc=_BASE + timedelta(hours=hours_offset),
        run_outcome=outcome,
        new_regressions_count=new_regressions,
        fixed_count=fixed,
    )


def test_derive_incidents_open_then_resolved() -> None:
    monitor = _monitor()
    runs = [
        _run("r1", hours_offset=0),
        _run("r2", hours_offset=24, new_regressions=2),
        _run("r3", hours_offset=48, new_regressions=1),
        _run("r4", hours_offset=72, fixed=3),
    ]
    incidents = derive_incidents([monitor], {"mon-1": runs}, now=_BASE)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.status == "resolved"
    assert incident.incident_id == "mon-1:r2"
    assert incident.opened_run_id == "r2"
    assert incident.new_regressions == 3
    assert incident.fixed_count == 3
    assert incident.resolved_at_utc == _BASE + timedelta(hours=72)
    assert incident.duration_hours == 48.0


def test_derive_incidents_still_open_uses_now() -> None:
    monitor = _monitor()
    runs = [_run("r1", hours_offset=0, new_regressions=1)]
    now = _BASE + timedelta(hours=10)
    incidents = derive_incidents([monitor], {"mon-1": runs}, now=now)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.status == "open"
    assert incident.resolved_at_utc is None
    assert incident.duration_hours == 10.0


def test_derive_incidents_ignores_fix_without_open_episode() -> None:
    monitor = _monitor()
    runs = [_run("r1", hours_offset=0, fixed=5)]
    incidents = derive_incidents([monitor], {"mon-1": runs}, now=_BASE)
    assert incidents == []


def test_derive_incidents_sequential_episodes() -> None:
    monitor = _monitor()
    runs = [
        _run("r1", hours_offset=0, new_regressions=1),
        _run("r2", hours_offset=10, fixed=1),
        _run("r3", hours_offset=20, new_regressions=1),
    ]
    incidents = derive_incidents(
        [monitor], {"mon-1": runs}, now=_BASE + timedelta(hours=30)
    )
    assert [i.status for i in incidents] == ["open", "resolved"]
    assert incidents[0].opened_run_id == "r3"
    assert incidents[1].opened_run_id == "r1"
    assert incidents[1].duration_hours == 10.0


def test_derive_incidents_sorts_runs_and_output() -> None:
    monitor_a = _monitor("mon-a")
    monitor_b = _monitor("mon-b")
    runs_a = [
        MonitorRunRecord(
            run_id="ra2",
            org_id="org-a",
            monitor_id="mon-a",
            run_at_utc=_BASE + timedelta(hours=5),
            run_outcome="success",
            new_regressions_count=1,
        ),
        MonitorRunRecord(
            run_id="ra1",
            org_id="org-a",
            monitor_id="mon-a",
            run_at_utc=_BASE + timedelta(hours=1),
            run_outcome="success",
            new_regressions_count=1,
        ),
    ]
    runs_b = [
        MonitorRunRecord(
            run_id="rb1",
            org_id="org-a",
            monitor_id="mon-b",
            run_at_utc=_BASE + timedelta(hours=3),
            run_outcome="success",
            new_regressions_count=1,
        )
    ]
    incidents = derive_incidents(
        [monitor_a, monitor_b],
        {"mon-a": runs_a, "mon-b": runs_b},
        now=_BASE + timedelta(hours=10),
    )
    # mon-a opens one episode at ra1 (earliest); ra2 accumulates into it.
    mon_a_incidents = [i for i in incidents if i.monitor_id == "mon-a"]
    assert len(mon_a_incidents) == 1
    assert mon_a_incidents[0].opened_run_id == "ra1"
    assert mon_a_incidents[0].new_regressions == 2
    # Output sorted newest opened first: mon-b (h3) before mon-a (h1).
    assert incidents[0].monitor_id == "mon-b"
    assert incidents[1].monitor_id == "mon-a"
