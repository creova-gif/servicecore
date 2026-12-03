from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from servicecore.alerts import (
    RegressionAlertPayload,
    _monitor_secret_env_name,
    build_regression_alert,
    dispatch_webhook_alert,
    execute_monitor_run,
    run_due_monitors,
    sign_webhook_payload,
    verify_webhook_signature,
)
from servicecore.api import InMemoryAuditStore, create_app, mint_auth_token
from servicecore.schemas import (
    AuditBundle,
    DiffItem,
    DiffReport,
    FindingEvidence,
    MonitorSchedule,
    RemediationPatch,
    ScannerError,
    SSRFBlockedError,
)

_AUTH_SECRET = "test-auth-secret-32-bytes-minimum"
_STRIPE_SECRET = "whsec_test_stripe_secret"
_PUBLIC_WEBHOOK_URL = "https://93.184.216.34/hook"


def _make_finding(
    *,
    finding_id: str,
    rule_id: str,
    fingerprint: str,
    target_url: str,
    selector: str = "img.hero",
) -> FindingEvidence:
    return FindingEvidence(
        finding_id=finding_id,
        source="axe-core",
        rule_id=rule_id,
        severity="critical",
        wcag_criterion="WCAG 2.1 SC 1.1.1",
        aoda_section="AODA IASR s.14(4)",
        target_url=target_url,
        target_selector=selector,
        raw_snippet='<img class="hero" src="/hero.png">',
        component_fingerprint=fingerprint,
        raw_scanner_sha256="a" * 64,
        description="Missing accessible attribute",
    )


class _MockSynthesizer:
    def synthesize(
        self, findings: list[FindingEvidence]
    ) -> tuple[list[RemediationPatch], int, int]:
        patches = [
            RemediationPatch(
                finding_id=f.finding_id,
                rule_id=f.rule_id,
                target_selector=f.target_selector,
                patch_kind="html_diff",
                before_snippet=f.raw_snippet,
                after_snippet='<img class="hero" src="/hero.png" alt="Hero">',
                wcag_criterion=f.wcag_criterion,
                aoda_section=f.aoda_section,
                component_fingerprint=f.component_fingerprint,
                synthesized_by="deterministic_template",
            )
            for f in findings
        ]
        return patches, 10, 10


class _SequenceScanner:
    def __init__(self, sequences: list[list[FindingEvidence]]) -> None:
        self._sequences = sequences
        self.call_count = 0

    def scan(self, target: str) -> list[FindingEvidence]:
        idx = min(self.call_count, len(self._sequences) - 1)
        self.call_count += 1
        return self._sequences[idx]


def test_dispatch_webhook_alert_blocks_loopback_ssrf() -> None:
    payload = RegressionAlertPayload(
        monitor_id="mon-1",
        org_id="org-a",
        target_url="https://example.com",
        audit_id="aud-2",
        baseline_audit_id="aud-1",
        new_regressions_count=1,
        rule_ids=["image-alt"],
        triggered_at_utc=datetime(2026, 1, 2, 12, 0, tzinfo=UTC),
        text="Regression detected",
    )
    with pytest.raises(SSRFBlockedError):
        dispatch_webhook_alert("http://127.0.0.1/hook", payload)


def test_dispatch_webhook_alert_posts_payload_via_mock_transport() -> None:
    captured: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    payload = RegressionAlertPayload(
        monitor_id="mon-1",
        org_id="org-a",
        target_url="https://example.com",
        audit_id="aud-2",
        baseline_audit_id="aud-1",
        new_regressions_count=2,
        rule_ids=["image-alt", "button-name"],
        triggered_at_utc=datetime(2026, 1, 2, 12, 0, tzinfo=UTC),
        text="2 regressions detected",
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok = dispatch_webhook_alert(_PUBLIC_WEBHOOK_URL, payload, client=client)
    assert ok is True
    assert len(captured) == 1
    assert captured[0]["monitor_id"] == "mon-1"
    assert captured[0]["new_regressions_count"] == 2
    assert captured[0]["rule_ids"] == ["image-alt", "button-name"]

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="server error")

    with httpx.Client(transport=httpx.MockTransport(error_handler)) as client:
        ok_err = dispatch_webhook_alert(_PUBLIC_WEBHOOK_URL, payload, client=client)
    assert ok_err is False


def test_build_regression_alert_extracts_unique_rules_and_counts() -> None:
    now = datetime(2026, 1, 3, 8, 30, tzinfo=UTC)
    monitor = MonitorSchedule(
        monitor_id="mon-abc",
        org_id="org-a",
        target_url="https://example.com",
    )
    audit = AuditBundle(
        audit_id="aud-curr",
        org_id="org-a",
        target_url="https://example.com",
    )
    diff = DiffReport(
        baseline_audit_id="aud-base",
        current_audit_id="aud-curr",
        new_regressions=[
            DiffItem(
                component_fingerprint="fp-1",
                rule_id="image-alt",
                status="NEW_REGRESSION",
                target_selector="img.a",
                target_url="https://example.com",
            ),
            DiffItem(
                component_fingerprint="fp-2",
                rule_id="image-alt",
                status="NEW_REGRESSION",
                target_selector="img.b",
                target_url="https://example.com",
            ),
            DiffItem(
                component_fingerprint="fp-3",
                rule_id="button-name",
                status="NEW_REGRESSION",
                target_selector="button.go",
                target_url="https://example.com",
            ),
        ],
    )
    payload = build_regression_alert(monitor, diff, audit, now=now)
    assert payload.monitor_id == "mon-abc"
    assert payload.org_id == "org-a"
    assert payload.audit_id == "aud-curr"
    assert payload.baseline_audit_id == "aud-base"
    assert payload.new_regressions_count == 3
    assert payload.rule_ids == ["image-alt", "button-name"]
    assert payload.triggered_at_utc == now
    assert "3 new regression(s)" in payload.text


def test_run_due_monitors_respects_cadence_enabled_and_regression_webhook() -> None:
    store = InMemoryAuditStore()
    t0 = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)

    due_first = MonitorSchedule(
        monitor_id="mon-due-first",
        org_id="org-a",
        target_url="https://example.com/a",
        cadence_hours=24,
        last_run_at_utc=None,
        enabled=True,
    )
    not_due = MonitorSchedule(
        monitor_id="mon-not-due",
        org_id="org-a",
        target_url="https://example.com/b",
        cadence_hours=24,
        last_run_at_utc=t0 - timedelta(hours=12),
        enabled=True,
    )
    disabled = MonitorSchedule(
        monitor_id="mon-disabled",
        org_id="org-a",
        target_url="https://example.com/c",
        cadence_hours=1,
        last_run_at_utc=None,
        enabled=False,
    )
    store.save_monitor(due_first)
    store.save_monitor(not_due)
    store.save_monitor(disabled)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/a",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/a",
        selector="button.submit",
    )
    scanner = _SequenceScanner([[f1], [f1], [f1, f2]])
    synth = _MockSynthesizer()

    posted_alerts: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        posted_alerts.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(202)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        # Run 1 at t0: only mon-due-first runs; diff is None -> no webhook
        res1 = run_due_monitors(
            store,
            "org-a",
            scanner=scanner,
            synthesizer=synth,  # type: ignore[arg-type]
            now=t0,
            webhook_url=_PUBLIC_WEBHOOK_URL,
            client=client,
        )
        assert [r.monitor.monitor_id for r in res1.results] == ["mon-due-first"]
        assert res1.results[0].diff is None
        assert res1.truncated is False
        assert posted_alerts == []

        # Run 2 at t0 + 24h: mon-due-first (no new regressions) and mon-not-due (now 36h elapsed) run;
        # neither has new regressions -> still no webhook
        t1 = t0 + timedelta(hours=24)
        res2 = run_due_monitors(
            store,
            "org-a",
            scanner=scanner,
            synthesizer=synth,  # type: ignore[arg-type]
            now=t1,
            webhook_url=_PUBLIC_WEBHOOK_URL,
            client=client,
        )
        assert {r.monitor.monitor_id for r in res2.results} == {"mon-due-first", "mon-not-due"}
        assert posted_alerts == []

        # Run 3 at t1 + 24h: scanner returns f1 + f2 -> new regression on button-name -> webhook fires
        t2 = t1 + timedelta(hours=24)
        res3 = run_due_monitors(
            store,
            "org-a",
            scanner=scanner,
            synthesizer=synth,  # type: ignore[arg-type]
            now=t2,
            webhook_url=_PUBLIC_WEBHOOK_URL,
            client=client,
        )
        assert len(res3.results) == 2
        assert len(posted_alerts) >= 1
        assert any(alert["rule_ids"] == ["button-name"] for alert in posted_alerts)


def test_post_monitors_run_due_endpoint_and_ssrf_422() -> None:
    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com",
    )
    app = create_app(
        auth_secret=_AUTH_SECRET,
        stripe_webhook_secret=_STRIPE_SECRET,
        scanner=_SequenceScanner([[f1]]),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    client = TestClient(app)
    org_a_headers = {
        "Authorization": f"Bearer {mint_auth_token('org-a', 'alice', _AUTH_SECRET)}"
    }
    org_b_headers = {
        "Authorization": f"Bearer {mint_auth_token('org-b', 'bob', _AUTH_SECRET)}"
    }

    create_resp = client.post(
        "/monitors",
        json={"target_url": "https://example.com", "cadence_hours": 12},
        headers=org_a_headers,
    )
    assert create_resp.status_code == 201
    mon_id = create_resp.json()["monitor_id"]

    # SSRF-blocked webhook_url returns 422
    ssrf_resp = client.post(
        "/monitors/run-due",
        json={"webhook_url": "http://127.0.0.1/hook"},
        headers=org_a_headers,
    )
    assert ssrf_resp.status_code == 422

    # Org B has no monitors, returns empty results
    org_b_resp = client.post("/monitors/run-due", json={}, headers=org_b_headers)
    assert org_b_resp.status_code == 200
    assert org_b_resp.json() == {"results": [], "truncated": False, "remaining_due": 0}

    # Org A runs its due monitor
    run_resp = client.post("/monitors/run-due", headers=org_a_headers)
    assert run_resp.status_code == 200
    payload = run_resp.json()
    assert len(payload["results"]) == 1
    assert payload["results"][0]["monitor"]["monitor_id"] == mon_id
    assert (
        payload["results"][0]["monitor"]["baseline_audit_id"]
        == payload["results"][0]["audit"]["audit_id"]
    )
    assert payload["results"][0]["run_record"]["run_outcome"] == "success"
    assert payload["truncated"] is False

    # Calling immediately again skips the monitor since cadence_hours=12 hasn't elapsed
    run_again_resp = client.post("/monitors/run-due", json={}, headers=org_a_headers)
    assert run_again_resp.status_code == 200
    assert run_again_resp.json()["results"] == []


def test_sign_webhook_payload_and_dispatch_header_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SERVICECORE_WEBHOOK_SECRET", raising=False)
    payload = RegressionAlertPayload(
        monitor_id="mon-1",
        org_id="org-a",
        target_url="https://example.com",
        audit_id="aud-2",
        baseline_audit_id="aud-1",
        new_regressions_count=1,
        rule_ids=["image-alt"],
        triggered_at_utc=datetime(2026, 1, 2, 12, 0, tzinfo=UTC),
        text="1 regression detected",
    )
    secret = "whsec_outbound_test_secret"
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok = dispatch_webhook_alert(
            _PUBLIC_WEBHOOK_URL,
            payload,
            signing_secret=secret,
            client=client,
        )
    assert ok is True
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.headers["content-type"] == "application/json"
    ts_header = req.headers.get("x-servicecore-timestamp")
    assert ts_header is not None
    assert ts_header.isdigit()
    sig_header = req.headers.get("x-servicecore-signature-256")
    assert sig_header is not None
    expected_sig = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"),
            f"{ts_header}.".encode() + req.content,
            hashlib.sha256,
        ).hexdigest()
    )
    assert hmac.compare_digest(sig_header, expected_sig)
    assert sig_header == sign_webhook_payload(req.content, secret, timestamp=ts_header)

    # When signing_secret is None and SERVICECORE_WEBHOOK_SECRET is unset, header is omitted
    captured_requests.clear()
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok_unsigned = dispatch_webhook_alert(_PUBLIC_WEBHOOK_URL, payload, client=client)
    assert ok_unsigned is True
    assert len(captured_requests) == 1
    assert "x-servicecore-timestamp" in captured_requests[0].headers
    assert "x-servicecore-signature-256" not in captured_requests[0].headers

    # Empty string signing_secret also omits the header even if env var is set
    monkeypatch.setenv("SERVICECORE_WEBHOOK_SECRET", secret)
    captured_requests.clear()
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok_empty = dispatch_webhook_alert(
            _PUBLIC_WEBHOOK_URL, payload, signing_secret="", client=client
        )
    assert ok_empty is True
    assert "x-servicecore-signature-256" not in captured_requests[0].headers

    # Env var fallback is used when signing_secret is None
    captured_requests.clear()
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok_env = dispatch_webhook_alert(_PUBLIC_WEBHOOK_URL, payload, client=client)
    assert ok_env is True
    env_req = captured_requests[0]
    env_ts = env_req.headers.get("x-servicecore-timestamp")
    assert env_ts is not None
    assert env_req.headers.get("x-servicecore-signature-256") == sign_webhook_payload(
        env_req.content, secret, timestamp=env_ts
    )


def test_run_due_monitors_passes_webhook_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SERVICECORE_WEBHOOK_SECRET", raising=False)
    store = InMemoryAuditStore()
    t0 = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    store.save_monitor(
        MonitorSchedule(
            monitor_id="mon-sig",
            org_id="org-a",
            target_url="https://example.com/sig",
            cadence_hours=24,
            last_run_at_utc=None,
            enabled=True,
        )
    )
    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/sig",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/sig",
        selector="button.submit",
    )
    scanner = _SequenceScanner([[f1], [f1, f2]])
    synth = _MockSynthesizer()
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(202)

    secret = "monitor_secret_123"
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run_due_monitors(
            store,
            "org-a",
            scanner=scanner,
            synthesizer=synth,  # type: ignore[arg-type]
            now=t0,
            webhook_url=_PUBLIC_WEBHOOK_URL,
            webhook_secret=secret,
            client=client,
        )
        assert captured_requests == []

        run_due_monitors(
            store,
            "org-a",
            scanner=scanner,
            synthesizer=synth,  # type: ignore[arg-type]
            now=t0 + timedelta(hours=24),
            webhook_url=_PUBLIC_WEBHOOK_URL,
            webhook_secret=secret,
            client=client,
        )
    assert len(captured_requests) == 1
    req = captured_requests[0]
    ts_header = req.headers.get("x-servicecore-timestamp")
    assert ts_header is not None
    assert req.headers.get("x-servicecore-event") == "monitor.regression"
    assert req.headers.get("x-servicecore-signature-256") == sign_webhook_payload(
        req.content, secret, timestamp=ts_header
    )


def test_verify_webhook_signature_valid_tampered_and_missing() -> None:
    secret = "whsec_verify_secret_123"
    raw_body = b'{"audit_id":"aud-1","new_regressions_count":2}'
    valid_sig = sign_webhook_payload(raw_body, secret)

    assert verify_webhook_signature(raw_body, valid_sig, secret) is True
    assert verify_webhook_signature(b'{"audit_id":"aud-1","new_regressions_count":99}', valid_sig, secret) is False
    assert verify_webhook_signature(raw_body, "sha256=" + ("0" * 64), secret) is False
    assert verify_webhook_signature(raw_body, None, secret) is False
    assert verify_webhook_signature(raw_body, "", secret) is False
    assert verify_webhook_signature(raw_body, valid_sig, "") is False


def test_dispatch_webhook_alert_includes_event_header() -> None:
    payload = RegressionAlertPayload(
        monitor_id="mon-evt",
        org_id="org-evt",
        target_url="https://example.com/evt",
        audit_id="aud-evt",
        baseline_audit_id="aud-base",
        new_regressions_count=1,
        rule_ids=["image-alt"],
        triggered_at_utc=datetime(2026, 1, 2, 0, 0, tzinfo=UTC),
        text="Regression detected",
    )
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok = dispatch_webhook_alert(_PUBLIC_WEBHOOK_URL, payload, signing_secret="sec", client=client)

    assert ok is True
    assert len(captured) == 1
    ts_header = captured[0].headers.get("x-servicecore-timestamp")
    assert ts_header is not None
    assert captured[0].headers.get("x-servicecore-event") == "monitor.regression"
    assert verify_webhook_signature(
        captured[0].content,
        captured[0].headers.get("x-servicecore-signature-256"),
        "sec",
        timestamp_header=ts_header,
        now=int(ts_header),
    ) is True


def test_verify_webhook_signature_timestamp_replay_window() -> None:
    secret = "whsec_replay_secret"
    raw_body = b'{"audit_id":"aud-9","new_regressions_count":1}'
    ts = "1700000000"
    sig = sign_webhook_payload(raw_body, secret, timestamp=ts)

    # Valid within replay window
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header=ts, max_age_seconds=300, now=1700000100
        )
        is True
    )
    # Boundary: exactly max_age_seconds is still valid
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header=ts, max_age_seconds=300, now=1700000300
        )
        is True
    )
    # Expired (now - ts > max_age_seconds)
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header=ts, max_age_seconds=300, now=1700000301
        )
        is False
    )
    # Future clock skew exceeding max_age_seconds
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header=ts, max_age_seconds=300, now=1699999699
        )
        is False
    )
    # Invalid non-integer timestamp
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header="not-an-int", max_age_seconds=300, now=1700000000
        )
        is False
    )
    # Tampered timestamp header fails signature check
    assert (
        verify_webhook_signature(
            raw_body, sig, secret, timestamp_header="1700000001", max_age_seconds=300, now=1700000001
        )
        is False
    )


class _RaisingScanner:
    def __init__(self, failing_target: str) -> None:
        self._failing_target = failing_target

    def scan(self, target: str) -> list[FindingEvidence]:
        if target == self._failing_target:
            raise ScannerError("simulated scan failure")
        return []


def test_run_due_monitors_isolates_failures_and_records_run_rows() -> None:
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 1, 0, 0, tzinfo=UTC)
    store.save_monitor(
        MonitorSchedule(
            monitor_id="mon-good",
            org_id="org-a",
            target_url="https://example.com/good",
            cadence_hours=24,
        )
    )
    store.save_monitor(
        MonitorSchedule(
            monitor_id="mon-bad",
            org_id="org-a",
            target_url="https://example.com/bad",
            cadence_hours=24,
        )
    )

    report = run_due_monitors(
        store,
        "org-a",
        scanner=_RaisingScanner("https://example.com/bad"),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        now=t0,
    )

    assert len(report.results) == 2
    by_monitor = {r.monitor.monitor_id: r for r in report.results}
    assert by_monitor["mon-good"].run_record is not None
    assert by_monitor["mon-good"].run_record.run_outcome == "success"
    assert by_monitor["mon-good"].audit is not None
    assert by_monitor["mon-bad"].run_record is not None
    assert by_monitor["mon-bad"].run_record.run_outcome == "failed"
    assert by_monitor["mon-bad"].audit is None
    assert by_monitor["mon-bad"].error is not None

    # Failed run still bumps last_run_at_utc so retry waits a full cadence
    bad_monitor = store.get_monitor("org-a", "mon-bad")
    assert bad_monitor is not None
    assert bad_monitor.last_run_at_utc == t0

    good_runs = store.list_monitor_runs("org-a", "mon-good")
    bad_runs = store.list_monitor_runs("org-a", "mon-bad")
    assert len(good_runs) == 1 and good_runs[0].run_outcome == "success"
    assert len(bad_runs) == 1 and bad_runs[0].run_outcome == "failed"
    assert bad_runs[0].error_detail is not None
    assert store.count_monitor_runs("org-a", run_outcome="failed") == 1
    assert store.count_monitor_runs("org-a", alert_outcome="delivered") == 0


def test_run_due_monitors_max_runs_reports_truncation() -> None:
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 2, 0, 0, tzinfo=UTC)
    for i in range(3):
        store.save_monitor(
            MonitorSchedule(
                monitor_id=f"mon-{i}",
                org_id="org-a",
                target_url=f"https://example.com/{i}",
                cadence_hours=24,
            )
        )

    scanner = _SequenceScanner([[]])
    report = run_due_monitors(
        store,
        "org-a",
        scanner=scanner,
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        now=t0,
        max_runs=2,
    )

    assert len(report.results) == 2
    assert report.truncated is True
    assert report.remaining_due == 1


def test_monitor_secret_env_name_is_injective_across_org_ids() -> None:
    # Distinct tenant identities must never share a webhook-secret env var:
    # separator/case variants and org/ref boundary shifts all stay distinct.
    names = {
        _monitor_secret_env_name(org, ref)
        for org, ref in [
            ("org-a", "HOOK"),
            ("org_a", "HOOK"),
            ("Org A", "HOOK"),
            ("org", "_HOOK"),
            ("org-", "A_HOOK"),
            ("org-a", "HOOK_2"),
        ]
    }
    assert len(names) == 6
    assert _monitor_secret_env_name("org-a", "HOOK") == (
        "SERVICECORE_WEBHOOK_SECRET_6F72672D61_HOOK"
    )


def test_execute_monitor_run_per_monitor_webhook_fail_closed_secret_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SERVICECORE_WEBHOOK_SECRET_6F72672D61_SVC_MISSING_SECRET", raising=False)
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 3, 0, 0, tzinfo=UTC)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/hook",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/hook",
        selector="button.submit",
    )
    baseline = AuditBundle(
        audit_id="aud-baseline",
        org_id="org-a",
        target_url="https://example.com/hook",
        findings=[f1],
    )
    store.save(baseline)
    monitor = MonitorSchedule(
        monitor_id="mon-hook",
        org_id="org-a",
        target_url="https://example.com/hook",
        cadence_hours=24,
        baseline_audit_id="aud-baseline",
        webhook_url=_PUBLIC_WEBHOOK_URL,
        webhook_secret_ref="SVC_MISSING_SECRET",
    )
    store.save_monitor(monitor)

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_SequenceScanner([[f1, f2]]),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            now=t0,
            client=client,
        )

    assert result.run_record is not None
    assert result.run_record.run_outcome == "success"
    assert result.run_record.new_regressions_count == 1
    assert result.run_record.fixed_count == 0
    # Configured-but-unresolvable secret ref fails closed: no unsigned send
    assert result.run_record.alert_outcome == "failed"
    assert captured == []


def test_execute_monitor_run_per_monitor_webhook_delivers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SERVICECORE_WEBHOOK_SECRET_6F72672D61_SVC_MONITOR_SECRET", "s3cret")
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 4, 0, 0, tzinfo=UTC)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/hook2",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/hook2",
        selector="button.submit",
    )
    baseline = AuditBundle(
        audit_id="aud-baseline-2",
        org_id="org-a",
        target_url="https://example.com/hook2",
        findings=[f1],
    )
    store.save(baseline)
    monitor = MonitorSchedule(
        monitor_id="mon-hook2",
        org_id="org-a",
        target_url="https://example.com/hook2",
        cadence_hours=24,
        baseline_audit_id="aud-baseline-2",
        webhook_url=_PUBLIC_WEBHOOK_URL,
        webhook_secret_ref="SVC_MONITOR_SECRET",
    )
    store.save_monitor(monitor)

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_SequenceScanner([[f1, f2]]),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            now=t0,
            client=client,
        )

    assert result.run_record is not None
    assert result.run_record.alert_outcome == "delivered"
    assert result.run_record.new_regressions_count == 1
    assert result.run_record.fixed_count == 0
    assert len(captured) == 1
    ts_header = captured[0].headers.get("x-servicecore-timestamp")
    assert ts_header is not None
    assert captured[0].headers.get("x-servicecore-signature-256") == sign_webhook_payload(
        captured[0].content, "s3cret", timestamp=ts_header
    )


def test_execute_monitor_run_alert_retries_and_records_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SERVICECORE_WEBHOOK_SECRET_6F72672D61_SVC_RETRY_SECRET", "retry-secret")
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 5, 0, 0, tzinfo=UTC)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/retry",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/retry",
        selector="button.submit",
    )
    baseline = AuditBundle(
        audit_id="aud-baseline-3",
        org_id="org-a",
        target_url="https://example.com/retry",
        findings=[f1],
    )
    store.save(baseline)
    monitor = MonitorSchedule(
        monitor_id="mon-retry",
        org_id="org-a",
        target_url="https://example.com/retry",
        cadence_hours=24,
        baseline_audit_id="aud-baseline-3",
        webhook_url=_PUBLIC_WEBHOOK_URL,
        webhook_secret_ref="SVC_RETRY_SECRET",
    )
    store.save_monitor(monitor)

    attempts = {"n": 0}

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(500, text="boom")
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(flaky_handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_SequenceScanner([[f1, f2]]),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            now=t0,
            client=client,
            alert_retry_delays=(0.0, 0.0),
        )

    assert attempts["n"] == 3
    assert result.run_record is not None
    assert result.run_record.alert_outcome == "delivered"
    assert result.audit is not None
    events = store.list_events("org-a", result.audit.audit_id)
    assert [e.action for e in events] == ["alert.delivered"]
    assert events[0].actor_sub == "system:monitor-scheduler"
    detail = json.loads(events[0].detail)
    assert detail["webhook_url"] == _PUBLIC_WEBHOOK_URL
    assert detail["signed"] is True
    assert detail["attempts"] == 3
    assert detail["payload"]["monitor_id"] == "mon-retry"


def test_execute_monitor_run_alert_failure_after_retries_records_event() -> None:
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 6, 0, 0, tzinfo=UTC)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/fail",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/fail",
        selector="button.submit",
    )
    baseline = AuditBundle(
        audit_id="aud-baseline-4",
        org_id="org-a",
        target_url="https://example.com/fail",
        findings=[f1],
    )
    store.save(baseline)
    monitor = MonitorSchedule(
        monitor_id="mon-fail",
        org_id="org-a",
        target_url="https://example.com/fail",
        cadence_hours=24,
        baseline_audit_id="aud-baseline-4",
        webhook_url=_PUBLIC_WEBHOOK_URL,
    )
    store.save_monitor(monitor)

    def dead_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="down")

    with httpx.Client(transport=httpx.MockTransport(dead_handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_SequenceScanner([[f1, f2]]),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            now=t0,
            client=client,
            alert_retry_delays=(0.0, 0.0),
        )

    assert result.run_record is not None
    assert result.run_record.alert_outcome == "failed"
    assert result.audit is not None
    events = store.list_events("org-a", result.audit.audit_id)
    assert [e.action for e in events] == ["alert.failed"]


def test_execute_monitor_run_ssrf_webhook_url_fails_closed() -> None:
    """Value: protects=SSRF-blocked monitor.webhook_url records alert.failed without sending;
    fails_when=SSRFBlockedError propagates and aborts the run or an unsigned/blocked send occurs;
    why_new=existing webhook tests cover delivery, retry, and secret-ref failure but not a
    stored SSRF-blocked webhook_url reaching _dispatch_alert_with_retry;
    seam=none; no_claim=none beyond protects"""
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 7, 0, 0, tzinfo=UTC)

    f1 = _make_finding(
        finding_id="f-1",
        rule_id="image-alt",
        fingerprint="fp-1",
        target_url="https://example.com/ssrf",
    )
    f2 = _make_finding(
        finding_id="f-2",
        rule_id="button-name",
        fingerprint="fp-2",
        target_url="https://example.com/ssrf",
        selector="button.submit",
    )
    baseline = AuditBundle(
        audit_id="aud-baseline-ssrf",
        org_id="org-a",
        target_url="https://example.com/ssrf",
        findings=[f1],
    )
    store.save(baseline)
    monitor = MonitorSchedule(
        monitor_id="mon-ssrf",
        org_id="org-a",
        target_url="https://example.com/ssrf",
        cadence_hours=24,
        baseline_audit_id="aud-baseline-ssrf",
        webhook_url="http://127.0.0.1/hook",
    )
    store.save_monitor(monitor)

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_SequenceScanner([[f1, f2]]),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            now=t0,
            client=client,
            alert_retry_delays=(0.0, 0.0),
        )

    assert result.run_record is not None
    assert result.run_record.run_outcome == "success"
    # SSRF rejection is deterministic: no retry storm, no bytes sent
    assert result.run_record.alert_outcome == "failed"
    assert captured == []
    assert result.audit is not None
    events = store.list_events("org-a", result.audit.audit_id)
    assert [e.action for e in events] == ["alert.failed"]


def test_run_due_monitors_isolation_belt_records_failed_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Value: protects=per-monitor isolation belt: an unexpected executor exception still
    yields a failed MonitorRunResult + persisted failed run row instead of aborting the sweep;
    fails_when=the try/except around execute_monitor_run is removed or swallows without recording;
    why_new=existing isolation test covers scanner failures inside the executor, not an
    executor-level raise escaping to the sweep loop;
    seam=none; no_claim=none beyond protects"""
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 8, 0, 0, tzinfo=UTC)
    store.save_monitor(
        MonitorSchedule(
            monitor_id="mon-belt",
            org_id="org-a",
            target_url="https://example.com/belt",
            cadence_hours=24,
        )
    )

    def _boom(*args: object, **kwargs: object) -> object:
        raise RuntimeError("unexpected executor bug")

    monkeypatch.setattr("servicecore.alerts.execute_monitor_run", _boom)

    report = run_due_monitors(store, "org-a", now=t0)

    assert len(report.results) == 1
    result = report.results[0]
    assert result.run_record is not None
    assert result.run_record.run_outcome == "failed"
    assert result.run_record.error_detail is not None
    assert "unexpected executor bug" in result.run_record.error_detail
    assert result.error is not None
    persisted = store.list_monitor_runs("org-a", "mon-belt")
    assert len(persisted) == 1
    assert persisted[0].run_outcome == "failed"


def test_execute_monitor_run_preserves_concurrent_monitor_patch() -> None:
    """A PATCH landing mid-run must not be reverted by the run's monitor write."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-race",
        org_id="org-a",
        target_url="https://example.com/race",
        cadence_hours=24,
        last_run_at_utc=None,
        enabled=True,
    )
    store.save_monitor(monitor)

    class _MutatingScanner:
        def scan(self, target: str) -> list[FindingEvidence]:
            # Simulate a concurrent PATCH /monitors/{id} during the audit.
            store.save_monitor(
                monitor.model_copy(
                    update={"enabled": False, "cadence_hours": 99, "max_pages": 7}
                )
            )
            return []

    result = execute_monitor_run(
        store,
        monitor,
        scanner=_MutatingScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )

    persisted = store.get_monitor("org-a", "mon-race")
    assert persisted is not None
    assert persisted.enabled is False
    assert persisted.cadence_hours == 99
    assert persisted.max_pages == 7
    assert result.audit is not None
    assert persisted.baseline_audit_id == result.audit.audit_id
    assert persisted.last_run_at_utc is not None


def test_execute_monitor_run_failure_preserves_concurrent_monitor_patch() -> None:
    """The failure path must also merge onto the freshest monitor, not the snapshot."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-race-fail",
        org_id="org-a",
        target_url="https://example.com/race-fail",
        cadence_hours=24,
        last_run_at_utc=None,
        enabled=True,
    )
    store.save_monitor(monitor)

    class _MutatingFailScanner:
        def scan(self, target: str) -> list[FindingEvidence]:
            store.save_monitor(
                monitor.model_copy(update={"enabled": False, "webhook_url": "https://93.184.216.34/hook"})
            )
            raise ScannerError("boom")

    result = execute_monitor_run(
        store,
        monitor,
        scanner=_MutatingFailScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )

    assert result.error is not None
    persisted = store.get_monitor("org-a", "mon-race-fail")
    assert persisted is not None
    assert persisted.enabled is False
    assert persisted.webhook_url == "https://93.184.216.34/hook"
    assert persisted.last_run_at_utc is not None


def test_post_scan_failure_updates_same_run_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A post-scan exception must fail the SAME run row and advance cadence.

    Regression: previously the exception escaped to the run_due_monitors
    isolation belt, which minted a SECOND failed run row with a new run_id and
    never updated last_run_at_utc — a deterministic poison-monitor retry loop.
    """
    store = InMemoryAuditStore()
    t0 = datetime(2026, 2, 8, 0, 0, tzinfo=UTC)
    monitor = MonitorSchedule(
        monitor_id="mon-postscan",
        org_id="org-a",
        target_url="https://example.com/postscan",
        cadence_hours=24,
        last_run_at_utc=None,
        enabled=True,
    )
    store.save_monitor(monitor)

    def _boom_save(bundle: AuditBundle) -> None:
        raise RuntimeError("post-scan store failure")

    monkeypatch.setattr(store, "save", _boom_save)

    report = run_due_monitors(
        store,
        "org-a",
        scanner=_SequenceScanner([[]]),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        now=t0,
    )

    assert len(report.results) == 1
    result = report.results[0]
    assert result.error is not None
    assert "post-scan store failure" in result.error
    persisted_runs = store.list_monitor_runs("org-a", "mon-postscan")
    assert len(persisted_runs) == 1
    assert persisted_runs[0].run_outcome == "failed"
    assert result.run_record is not None
    assert persisted_runs[0].run_id == result.run_record.run_id
    persisted_monitor = store.get_monitor("org-a", "mon-postscan")
    assert persisted_monitor is not None
    assert persisted_monitor.last_run_at_utc == t0


def test_execute_monitor_run_failure_dispatches_monitor_run_failed_webhook() -> None:
    """A failed run notifies the monitor's webhook with a signed monitor_run.failed event."""
    store = InMemoryAuditStore()
    secret = "whsec_failure_test"
    monitor = MonitorSchedule(
        monitor_id="mon-failhook",
        org_id="org-a",
        target_url="https://example.com/dead",
        cadence_hours=24,
        webhook_url=_PUBLIC_WEBHOOK_URL,
    )
    store.save_monitor(monitor)

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_RaisingScanner("https://example.com/dead"),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            webhook_secret=secret,
            client=client,
            alert_retry_delays=(),
        )

    assert result.error is not None
    assert result.run_record is not None
    assert result.run_record.run_outcome == "failed"
    assert len(captured) == 1
    request = captured[0]
    assert request.headers.get("x-servicecore-event") == "monitor_run.failed"
    body = json.loads(request.content.decode("utf-8"))
    assert body["monitor_id"] == "mon-failhook"
    assert body["org_id"] == "org-a"
    assert body["target_url"] == "https://example.com/dead"
    assert body["run_id"] == result.run_record.run_id
    assert "simulated scan failure" in body["error"]
    ts_header = request.headers.get("x-servicecore-timestamp")
    sig_header = request.headers.get("x-servicecore-signature-256")
    assert ts_header is not None and sig_header is not None
    assert sig_header == sign_webhook_payload(
        request.content, secret, timestamp=ts_header
    )

    events = store.list_events("org-a", f"monitor:{monitor.monitor_id}")
    delivered = [e for e in events if e.action == "alert.delivered"]
    assert len(delivered) == 1
    detail = json.loads(delivered[0].detail)
    assert detail["event"] == "monitor_run.failed"
    assert detail["signed"] is True
    assert detail["attempts"] == 1


def test_execute_monitor_run_failure_without_webhook_sends_nothing() -> None:
    """No configured webhook -> no dispatch and no alert.* events."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-failnowhook",
        org_id="org-a",
        target_url="https://example.com/dead2",
        cadence_hours=24,
    )
    store.save_monitor(monitor)

    result = execute_monitor_run(
        store,
        monitor,
        scanner=_RaisingScanner("https://example.com/dead2"),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        alert_retry_delays=(),
    )

    assert result.run_record is not None
    assert result.run_record.run_outcome == "failed"
    events = store.list_events("org-a", f"monitor:{monitor.monitor_id}")
    assert [e.action for e in events] == ["monitor.run_failed"]


def test_execute_monitor_run_failure_webhook_retry_records_alert_failed() -> None:
    """A failing failure-webhook endpoint records alert.failed after retries."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-fail500",
        org_id="org-a",
        target_url="https://example.com/dead3",
        cadence_hours=24,
        webhook_url=_PUBLIC_WEBHOOK_URL,
    )
    store.save_monitor(monitor)

    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(500, text="boom")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_RaisingScanner("https://example.com/dead3"),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            client=client,
            alert_retry_delays=(0.0, 0.0),
        )

    assert result.run_record is not None
    assert result.run_record.run_outcome == "failed"
    assert attempts == 3
    events = store.list_events("org-a", f"monitor:{monitor.monitor_id}")
    failed = [e for e in events if e.action == "alert.failed"]
    assert len(failed) == 1
    detail = json.loads(failed[0].detail)
    assert detail["event"] == "monitor_run.failed"
    assert detail["attempts"] == 3


def test_execute_monitor_run_failure_unresolvable_secret_ref_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A configured-but-unresolvable webhook_secret_ref never sends unsigned."""
    store = InMemoryAuditStore()
    monkeypatch.delenv("SERVICECORE_WEBHOOK_SECRET", raising=False)
    monitor = MonitorSchedule(
        monitor_id="mon-failref",
        org_id="org-a",
        target_url="https://example.com/dead4",
        cadence_hours=24,
        webhook_url=_PUBLIC_WEBHOOK_URL,
        webhook_secret_ref="MISSING_REF",
    )
    store.save_monitor(monitor)

    sent = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sent
        sent = True
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = execute_monitor_run(
            store,
            monitor,
            scanner=_RaisingScanner("https://example.com/dead4"),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
            client=client,
            alert_retry_delays=(),
        )

    assert result.run_record is not None
    assert result.run_record.run_outcome == "failed"
    assert sent is False
    events = store.list_events("org-a", f"monitor:{monitor.monitor_id}")
    failed = [e for e in events if e.action == "alert.failed"]
    assert len(failed) == 1
    detail = json.loads(failed[0].detail)
    assert detail["event"] == "monitor_run.failed"
    assert detail["attempts"] == 0
    assert "MISSING_REF" in str(detail["reason"])


def test_execute_monitor_run_skips_when_claim_held() -> None:
    """T1: an active claim fences out a concurrent run — no run row, no scan."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-fenced",
        org_id="org-a",
        target_url="https://example.com/fenced",
        cadence_hours=24,
    )
    store.save_monitor(monitor)

    assert store.try_claim_monitor_run(
        "org-a",
        "mon-fenced",
        claim_token="claim-other",
        ttl_seconds=600.0,
    )

    scanner = _SequenceScanner([[]])
    result = execute_monitor_run(
        store,
        monitor,
        scanner=scanner,
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )

    assert result.error == "monitor run already in progress"
    assert result.run_record is None
    assert result.audit is None
    assert scanner.call_count == 0
    assert store.list_monitor_runs("org-a", "mon-fenced") == []
    persisted = store.get_monitor("org-a", "mon-fenced")
    assert persisted is not None
    assert persisted.last_run_at_utc is None


def test_execute_monitor_run_releases_claim_after_completion() -> None:
    """A finished run frees the claim so the next scheduled run proceeds."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-release",
        org_id="org-a",
        target_url="https://example.com/release",
        cadence_hours=24,
    )
    store.save_monitor(monitor)

    first = execute_monitor_run(
        store,
        monitor,
        scanner=_SequenceScanner([[]]),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    assert first.run_record is not None
    assert first.run_record.run_outcome == "success"

    # Claim was released on completion — probe verifies directly.
    assert store.try_claim_monitor_run(
        "org-a",
        "mon-release",
        claim_token="claim-probe",
        ttl_seconds=600.0,
    )
    store.release_monitor_run_claim(
        "org-a", "mon-release", claim_token="claim-probe"
    )

    second = execute_monitor_run(
        store,
        monitor,
        scanner=_SequenceScanner([[]]),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    assert second.run_record is not None
    assert second.run_record.run_outcome == "success"


def test_execute_monitor_run_proceeds_after_claim_expiry() -> None:
    """An orphaned claim older than its TTL does not fence forever."""
    store = InMemoryAuditStore()
    monitor = MonitorSchedule(
        monitor_id="mon-expired",
        org_id="org-a",
        target_url="https://example.com/expired",
        cadence_hours=24,
    )
    store.save_monitor(monitor)

    past = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    assert store.try_claim_monitor_run(
        "org-a",
        "mon-expired",
        claim_token="claim-stale",
        ttl_seconds=60.0,
        now=past,
    )

    result = execute_monitor_run(
        store,
        monitor,
        scanner=_SequenceScanner([[]]),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        now=datetime(2026, 1, 1, 0, 2, tzinfo=UTC),
    )
    assert result.run_record is not None
    assert result.run_record.run_outcome == "success"


def test_release_monitor_run_claim_is_token_checked() -> None:
    """A stale owner cannot release a newer claim."""
    store = InMemoryAuditStore()
    assert store.try_claim_monitor_run(
        "org-a", "mon-tok", claim_token="claim-a", ttl_seconds=600.0
    )
    assert not store.release_monitor_run_claim(
        "org-a", "mon-tok", claim_token="claim-b"
    )
    # Original claim still held.
    assert not store.try_claim_monitor_run(
        "org-a", "mon-tok", claim_token="claim-c", ttl_seconds=600.0
    )
    assert store.release_monitor_run_claim(
        "org-a", "mon-tok", claim_token="claim-a"
    )
