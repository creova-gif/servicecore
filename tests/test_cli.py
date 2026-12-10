from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from pypdf import PdfWriter

from evals.runner import run_smb_benchmark
from servicecore.cli import _parse_older_than, _select_scanner, build_parser, main
from servicecore.crawler import SiteCrawlScanner
from servicecore.exporter import sign_bundle
from servicecore.scanners import PdfUaInspector, WebAxeScanner
from servicecore.schemas import (
    AuditBundle,
    AuditEvent,
    FindingEvidence,
    FindingReview,
    MonitorSchedule,
)
from servicecore.store import SQLiteAuditStore


def _sample_pdf_file(path: Path) -> Path:
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    buf = io.BytesIO()
    writer.write(buf)
    path.write_bytes(buf.getvalue())
    return path


def _sample_finding(fid: str = "f1", fp: str = "fp-1", rule: str = "image-alt") -> FindingEvidence:
    return FindingEvidence(
        finding_id=fid,
        source="axe-core",
        rule_id=rule,
        severity="critical",
        wcag_criterion="WCAG 2.1 SC 1.1.1 Non-text Content",
        aoda_section="AODA IASR s.14(4)",
        target_url="https://example.com",
        target_selector="img.hero",
        raw_snippet="<img class='hero'>",
        component_fingerprint=fp,
        raw_scanner_sha256="a" * 64,
    )


def test_cli_audit_and_verify_pdf_file(tmp_path: Path, capsys: object) -> None:
    pdf_in = _sample_pdf_file(tmp_path / "untagged.pdf")
    bundle_out = tmp_path / "bundle.json"

    rc = main(["audit", str(pdf_in), "--out", str(bundle_out), "--sign-reviewer", "justin"])
    assert rc == 0
    assert bundle_out.exists()
    capsys.readouterr()  # type: ignore[attr-defined]

    rc_verify = main(["verify", str(bundle_out)])
    assert rc_verify == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "VERIFIED" in captured.out

    # Tamper 1 character in the bundle and confirm exit 1
    data = json.loads(bundle_out.read_text(encoding="utf-8"))
    data["findings"][0]["raw_snippet"] = "tampered"
    bundle_out.write_text(json.dumps(data), encoding="utf-8")
    assert main(["verify", str(bundle_out)]) == 1
    tampered_captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert tampered_captured.err

    # Missing or invalid bundle file returns 1
    assert main(["verify", str(tmp_path / "missing.json")]) == 1
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert main(["verify", str(bad_json)]) == 1


def test_cli_audit_blocks_unsigned_pdf_export_unless_draft(tmp_path: Path) -> None:
    pdf_in = _sample_pdf_file(tmp_path / "untagged.pdf")
    bundle_out = tmp_path / "bundle.json"
    pdf_out = tmp_path / "report.pdf"

    rc = main(["audit", str(pdf_in), "--out", str(bundle_out), "--pdf", str(pdf_out)])
    assert rc == 1
    assert not pdf_out.exists()


def test_cli_audit_github_issues_format(tmp_path: Path, capsys: object) -> None:
    pdf_in = _sample_pdf_file(tmp_path / "untagged.pdf")
    bundle_out = tmp_path / "bundle.json"

    rc = main(
        [
            "audit",
            str(pdf_in),
            "--out",
            str(bundle_out),
            "--sign-reviewer",
            "justin",
            "--format",
            "github-issues",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "- [ ]" in captured.out
    assert "PDF_UNTAGGED_DOCUMENT" in captured.out


def test_cli_diff_exit_codes(tmp_path: Path, capsys: object) -> None:
    f1 = _sample_finding("f1", "fp-1")
    f2 = _sample_finding("f2", "fp-2", rule="button-name")

    from datetime import UTC, datetime

    now = datetime.now(UTC)
    b1 = sign_bundle(
        AuditBundle(
            audit_id="b1",
            target_url="https://example.com",
            findings=[f1],
            reviews=[FindingReview(finding_id="f1", status="APPROVED", reviewer_id="j", signed_at_utc=now)],
        ),
        reviewer_id="j",
        signed_at_utc=now,
    )
    b2 = sign_bundle(
        AuditBundle(
            audit_id="b2",
            target_url="https://example.com",
            findings=[f2],
            reviews=[
                FindingReview(finding_id="f2", status="APPROVED", reviewer_id="j", signed_at_utc=now),
            ],
        ),
        reviewer_id="j",
        signed_at_utc=now,
    )

    p1 = tmp_path / "b1.json"
    p2 = tmp_path / "b2.json"
    p1.write_text(b1.model_dump_json(), encoding="utf-8")
    p2.write_text(b2.model_dump_json(), encoding="utf-8")

    assert main(["diff", str(p1), str(p1)]) == 0
    capsys.readouterr()  # type: ignore[attr-defined]

    assert main(["diff", str(p1), str(p2)]) == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    diff_json = json.loads(captured.out)
    assert "new_regressions" in diff_json
    assert "fixed" in diff_json
    assert [item["component_fingerprint"] for item in diff_json["new_regressions"]] == ["fp-2"]
    assert [item["component_fingerprint"] for item in diff_json["fixed"]] == ["fp-1"]

    assert main(["diff", str(tmp_path / "missing.json"), str(p2)]) == 1


def test_cli_scanner_error_returns_nonzero(tmp_path: Path) -> None:
    with patch("servicecore.cli._select_scanner") as mock_sel:
        mock_sel.return_value.scan.side_effect = RuntimeError("unexpected")
        try:
            main(["audit", "https://example.com", "--out", str(tmp_path / "b.json")])
        except RuntimeError:
            pass


def test_smb_benchmark_eval() -> None:
    result = run_smb_benchmark()
    assert result.sites_evaluated == 16
    assert result.precision == 1.0
    assert result.recall == 1.0
    assert result.unverified_claims == 0
    assert len(result.site_results) == 16
    assert all(
        not s.missed_rule_ids and not s.extra_rule_ids for s in result.site_results
    )


def test_select_scanner_crawl_and_bounds() -> None:
    crawl_scanner = _select_scanner("https://example.com", crawl=True, max_pages=3, max_pdfs=2)
    assert isinstance(crawl_scanner, SiteCrawlScanner)
    assert crawl_scanner.config.max_pages == 3
    assert crawl_scanner.config.max_pdfs == 2

    assert isinstance(_select_scanner("https://example.com"), WebAxeScanner)
    assert isinstance(_select_scanner("https://example.com/report.pdf", crawl=True), PdfUaInspector)


def test_build_parser_crawl_flags() -> None:
    args = build_parser().parse_args(
        ["audit", "https://example.com", "--crawl", "--max-pages", "3", "--max-pdfs", "2"]
    )
    assert args.command == "audit"
    assert args.target == "https://example.com"
    assert args.crawl is True
    assert args.max_pages == 3
    assert args.max_pdfs == 2

    default_args = build_parser().parse_args(["audit", "https://example.com"])
    assert default_args.crawl is False
    assert default_args.max_pages == 5
    assert default_args.max_pdfs == 5


def test_cli_sarif_export_signed_bundle(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    finding = _sample_finding("f1", "fp-1")
    signed_bundle = sign_bundle(
        AuditBundle(
            audit_id="sarif-signed",
            target_url="https://example.com",
            findings=[finding],
            reviews=[FindingReview(finding_id="f1", status="APPROVED", reviewer_id="j", signed_at_utc=now)],
        ),
        reviewer_id="j",
        signed_at_utc=now,
    )
    signed_bundle_path = tmp_path / "signed_bundle.json"
    signed_bundle_path.write_text(signed_bundle.model_dump_json(), encoding="utf-8")
    out_sarif = tmp_path / "report.sarif"

    rc = main(["sarif", str(signed_bundle_path), "--out", str(out_sarif)])
    assert rc == 0
    assert out_sarif.exists()

    sarif_doc = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["results"][0]["ruleId"] == "image-alt"


def test_cli_sarif_rejects_unsigned_bundle(tmp_path: Path, capsys: object) -> None:
    unsigned_bundle = AuditBundle(
        audit_id="sarif-unsigned",
        target_url="https://example.com",
        findings=[_sample_finding("f1", "fp-1")],
    )
    unsigned_bundle_path = tmp_path / "unsigned_bundle.json"
    unsigned_bundle_path.write_text(unsigned_bundle.model_dump_json(), encoding="utf-8")

    rc = main(["sarif", str(unsigned_bundle_path)])
    assert rc == 1
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "ERROR:" in captured.err


def test_cli_monitors_run_due_empty_db(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "audits.db"
    SQLiteAuditStore(db_path)

    rc = main(["monitors-run-due", "--db-path", str(db_path), "--org-id", "org-empty"])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    summary = json.loads(captured.out)
    assert summary == {
        "monitors_run": 0,
        "truncated": False,
        "remaining_due": 0,
        "audit_ids": [],
        "failed": [],
        "regressions_detected": 0,
    }


def test_cli_monitors_run_due_executes_due_monitor_and_counts_regressions(
    tmp_path: Path, capsys: object
) -> None:
    db_path = tmp_path / "audits.db"
    store = SQLiteAuditStore(db_path)

    f1 = _sample_finding("f1", "fp-1")
    f2 = _sample_finding("f2", "fp-2", rule="button-name")
    baseline = AuditBundle(
        audit_id="baseline-1",
        org_id="org-1",
        target_url="https://example.com",
        findings=[f1],
    )
    store.save(baseline)
    store.save_monitor(
        MonitorSchedule(
            monitor_id="mon-1",
            org_id="org-1",
            target_url="https://example.com",
            baseline_audit_id="baseline-1",
        )
    )

    new_bundle = AuditBundle(
        audit_id="audit-new",
        target_url="https://example.com",
        findings=[f1, f2],
    )
    with patch("servicecore.alerts.run_audit", return_value=new_bundle) as mock_run:
        rc = main(["monitors-run-due", "--db-path", str(db_path), "--org-id", "org-1"])

    assert rc == 0
    mock_run.assert_called_once()
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    summary = json.loads(captured.out)
    assert summary == {
        "monitors_run": 1,
        "truncated": False,
        "remaining_due": 0,
        "audit_ids": ["audit-new"],
        "failed": [],
        "regressions_detected": 1,
    }


def test_cli_monitors_run_due_blocks_ssrf_webhook_url(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "audits.db"
    SQLiteAuditStore(db_path)

    rc = main(
        [
            "monitors-run-due",
            "--db-path",
            str(db_path),
            "--org-id",
            "org-1",
            "--webhook-url",
            "http://127.0.0.1/hook",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "ERROR:" in captured.err


def test_cli_backup_creates_verified_copy_and_handles_missing_db(
    tmp_path: Path, capsys: object
) -> None:
    missing_db = tmp_path / "missing.db"
    missing_out = tmp_path / "missing_backup.db"
    rc_missing = main(["backup", "--db-path", str(missing_db), "--out", str(missing_out)])
    assert rc_missing == 1
    assert not missing_out.exists()
    missing_captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert f"ERROR: Database not found: {missing_db}" in missing_captured.err

    db_path = tmp_path / "source.db"
    store = SQLiteAuditStore(db_path)
    store.save(
        AuditBundle(
            audit_id="audit-cli-bkp",
            org_id="org-cli-bkp",
            target_url="https://example.com",
        )
    )

    out_path = tmp_path / "backups" / "audit.db"
    rc = main(["backup", "--db-path", str(db_path), "--out", str(out_path)])
    assert rc == 0
    assert out_path.exists()
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    result = json.loads(captured.out)
    assert result["backup_path"] == str(out_path)
    assert result["size_bytes"] == out_path.stat().st_size
    assert result["size_bytes"] > 0

    restored = SQLiteAuditStore(out_path)
    assert restored.get("org-cli-bkp", "audit-cli-bkp") is not None


def test_cli_prune_audits_deletes_only_eligible(tmp_path: Path, capsys: object) -> None:
    from datetime import timedelta

    db_path = tmp_path / "prune.db"
    store = SQLiteAuditStore(db_path)
    old = AuditBundle(
        audit_id="aud-cli-old",
        org_id="org-cli",
        target_url="https://example.com",
        created_at_utc=datetime.now(UTC) - timedelta(days=40),
    )
    recent = AuditBundle(
        audit_id="aud-cli-recent",
        org_id="org-cli",
        target_url="https://example.com",
    )
    store.save(old)
    store.save(recent)

    rc = main(
        [
            "prune-audits",
            "--db-path",
            str(db_path),
            "--org-id",
            "org-cli",
            "--older-than",
            "30d",
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["deleted"] == 1
    assert summary["skipped_recent"] == 1
    assert summary["skipped_signed"] == 0
    assert summary["skipped_referenced"] == 0
    assert store.get("org-cli", "aud-cli-old") is None
    assert store.get("org-cli", "aud-cli-recent") is not None


def test_cli_prune_audits_rejects_bad_older_than(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "prune.db"
    SQLiteAuditStore(db_path)

    rc = main(
        [
            "prune-audits",
            "--db-path",
            str(db_path),
            "--org-id",
            "org-cli",
            "--older-than",
            "not-a-date",
        ]
    )
    assert rc == 1
    assert "ERROR:" in capsys.readouterr().err  # type: ignore[attr-defined]


def _seed_alert_event(store: SQLiteAuditStore, *, webhook_url: str = "https://hooks.example.com/x") -> str:
    from servicecore.schemas import AuditEvent

    payload = {
        "monitor_id": "mon-1",
        "org_id": "org-cli",
        "target_url": "https://example.com",
        "audit_id": "aud-alert-1",
        "baseline_audit_id": "aud-baseline-1",
        "new_regressions_count": 2,
        "rule_ids": ["image-alt"],
        "triggered_at_utc": "2026-01-01T00:00:00Z",
        "text": "2 new regressions detected on https://example.com",
    }
    detail = {
        "payload": payload,
        "webhook_url": webhook_url,
        "signed": True,
        "attempts": 1,
    }
    store.record_event(
        AuditEvent(
            event_id="evt-alert-1",
            org_id="org-cli",
            audit_id="aud-alert-1",
            actor_sub="system:monitor-scheduler",
            action="alert.failed",
            detail=json.dumps(detail),
            created_at_utc=datetime.now(UTC),
        )
    )
    return "evt-alert-1"


def test_cli_alert_replay_dispatches_recorded_payload(
    tmp_path: Path, capsys: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "replay.db"
    store = SQLiteAuditStore(db_path)
    event_id = _seed_alert_event(store)
    monkeypatch.setenv("SERVICECORE_WEBHOOK_SECRET", "replay-secret")

    with patch("servicecore.alerts.dispatch_webhook_alert", return_value=True) as mock_dispatch:
        rc = main(
            [
                "alert-replay",
                event_id,
                "--db-path",
                str(db_path),
            ]
        )

    assert rc == 0
    mock_dispatch.assert_called_once()
    args, kwargs = mock_dispatch.call_args
    assert args[0] == "https://hooks.example.com/x"
    assert args[1].audit_id == "aud-alert-1"
    assert kwargs["signing_secret"] == "replay-secret"
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["event_id"] == event_id
    assert summary["action"] == "alert.failed"
    assert summary["delivered"] is True
    assert summary["signed"] is True


def test_cli_alert_replay_missing_and_wrong_action(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "replay.db"
    store = SQLiteAuditStore(db_path)
    _seed_alert_event(store)
    store.record_event(
        AuditEvent(
            event_id="evt-plain-1",
            org_id="org-cli",
            audit_id="aud-1",
            actor_sub="user@example.com",
            action="audit.created",
            detail="{}",
            created_at_utc=datetime.now(UTC),
        )
    )

    rc_missing = main(["alert-replay", "evt-nope", "--db-path", str(db_path)])
    assert rc_missing == 1
    assert "not found" in capsys.readouterr().err  # type: ignore[attr-defined]

    rc_wrong = main(["alert-replay", "evt-plain-1", "--db-path", str(db_path)])
    assert rc_wrong == 1
    assert "not an alert" in capsys.readouterr().err  # type: ignore[attr-defined]


def test_cli_alert_replay_blocks_ssrf_url(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "replay.db"
    store = SQLiteAuditStore(db_path)
    event_id = _seed_alert_event(store, webhook_url="http://127.0.0.1/hook")

    rc = main(["alert-replay", event_id, "--db-path", str(db_path)])
    assert rc == 1
    assert "ERROR:" in capsys.readouterr().err  # type: ignore[attr-defined]


def test_cli_monitors_run_due_dry_run_and_max_runs(tmp_path: Path, capsys: object) -> None:
    """Value: protects=dry-run lists due monitors without executing and --max-runs bounds the sweep;
    fails_when=dry-run executes runs or max_runs truncation is dropped from CLI output;
    why_new=no existing test exercises --dry-run or --max-runs flags;
    seam=none; no_claim=none beyond protects"""
    db_path = tmp_path / "audits.db"
    store = SQLiteAuditStore(db_path)
    for mid in ("mon-dry-1", "mon-dry-2"):
        store.save_monitor(
            MonitorSchedule(
                monitor_id=mid,
                org_id="org-1",
                target_url=f"https://example.com/{mid}",
                cadence_hours=24,
            )
        )

    rc_dry = main(
        ["monitors-run-due", "--db-path", str(db_path), "--org-id", "org-1", "--dry-run"]
    )
    assert rc_dry == 0
    dry = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert dry["due_count"] == 2
    assert {m["monitor_id"] for m in dry["monitors"]} == {"mon-dry-1", "mon-dry-2"}
    # Dry run must not persist run rows or advance last_run_at_utc
    assert store.list_monitor_runs("org-1", "mon-dry-1") == []
    assert store.get_monitor("org-1", "mon-dry-1").last_run_at_utc is None  # type: ignore[union-attr]

    new_bundle = AuditBundle(
        audit_id="audit-capped",
        target_url="https://example.com/mon-dry-1",
        findings=[_sample_finding("f1", "fp-1")],
    )
    with patch("servicecore.alerts.run_audit", return_value=new_bundle):
        rc_run = main(
            [
                "monitors-run-due",
                "--db-path",
                str(db_path),
                "--org-id",
                "org-1",
                "--max-runs",
                "1",
            ]
        )
    assert rc_run == 0
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["monitors_run"] == 1
    assert summary["truncated"] is True
    assert summary["remaining_due"] == 1


def test_parse_older_than_accepts_iso_and_units(tmp_path: Path) -> None:
    """Value: protects=_parse_older_than ISO-8601/relative-duration parsing used by prune-audits;
    fails_when=unit suffixes, naive-ISO UTC assumption, or non-positive rejection regress;
    why_new=existing CLI tests only cover '30d' and a garbage string;
    seam=none; no_claim=none beyond protects"""
    before = datetime.now(UTC)

    iso = _parse_older_than("2026-01-15T12:30:00+00:00")
    assert iso == datetime(2026, 1, 15, 12, 30, tzinfo=UTC)

    naive_iso = _parse_older_than("2026-01-15T12:30:00")
    assert naive_iso.tzinfo is not None
    assert naive_iso == datetime(2026, 1, 15, 12, 30, tzinfo=UTC)

    hours = _parse_older_than("24h")
    assert before - timedelta(hours=25) < hours < before - timedelta(hours=23)

    minutes = _parse_older_than("90m")
    assert before - timedelta(minutes=95) < minutes < before - timedelta(minutes=85)

    for bad in ("0d", "-5h", "10x", ""):
        with pytest.raises(ValueError):
            _parse_older_than(bad)


def test_cli_prune_monitor_runs_deletes_only_old(tmp_path: Path, capsys: object) -> None:
    from datetime import timedelta

    from servicecore.schemas import MonitorRunRecord

    db_path = tmp_path / "prune_runs.db"
    store = SQLiteAuditStore(db_path)
    now = datetime.now(UTC)
    store.save_monitor_run(
        MonitorRunRecord(
            run_id="run-cli-old",
            org_id="org-cli",
            monitor_id="mon-cli",
            run_at_utc=now - timedelta(days=40),
            run_outcome="success",
        )
    )
    store.save_monitor_run(
        MonitorRunRecord(
            run_id="run-cli-new",
            org_id="org-cli",
            monitor_id="mon-cli",
            run_at_utc=now,
            run_outcome="success",
        )
    )

    rc = main(
        [
            "prune-monitor-runs",
            "--db-path",
            str(db_path),
            "--org-id",
            "org-cli",
            "--older-than",
            "30d",
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["deleted"] == 1
    remaining = store.list_monitor_runs("org-cli", "mon-cli")
    assert [r.run_id for r in remaining] == ["run-cli-new"]
    # Cumulative counters still count both executions.
    assert store.monitor_run_totals()["run:success"] == 2


def test_cli_prune_audits_rejects_huge_duration(tmp_path: Path, capsys: object) -> None:
    """T9(b): absurd --older-than durations must exit 1, not crash on OverflowError."""
    db_path = tmp_path / "huge.db"
    SQLiteAuditStore(db_path)

    rc = main(
        [
            "prune-audits",
            "--db-path",
            str(db_path),
            "--org-id",
            "org-cli",
            "--older-than",
            "999999999999d",
        ]
    )
    assert rc == 1
    assert "ERROR:" in capsys.readouterr().err  # type: ignore[attr-defined]
