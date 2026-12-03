"""Tests for playbooks v1 (ADR-002): builtin library, CRUD, apply, derived outcomes."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from servicecore.api import InMemoryAuditStore, SQLiteAuditStore, create_app, mint_auth_token
from servicecore.playbooks import (
    BUILTIN_PLAYBOOKS,
    derive_playbook_outcomes,
    effective_playbooks,
    resolve_playbook,
)
from servicecore.schemas import (
    DiffItem,
    DiffReport,
    FindingEvidence,
    MonitorRunRecord,
    Playbook,
    PlaybookOutcome,
    RemediationPatch,
)
from servicecore.store import AuditStore

_AUTH_SECRET = "test-auth-secret-32-bytes-minimum"


def _auth_header(org_id: str, sub: str = "user-1") -> dict[str, str]:
    token = mint_auth_token(org_id=org_id, sub=sub, secret=_AUTH_SECRET)
    return {"Authorization": f"Bearer {token}"}


class _MockScanner:
    def scan(self, target: str) -> list[FindingEvidence]:
        return [
            FindingEvidence(
                finding_id="f-1",
                source="axe-core",
                rule_id="image-alt",
                severity="critical",
                wcag_criterion="WCAG 2.1 SC 1.1.1 Non-text Content",
                aoda_section="AODA IASR s.14(4)",
                target_url=target,
                target_selector="img.hero",
                raw_snippet='<img class="hero" src="/hero.png">',
                component_fingerprint="fp-hero-img",
                raw_scanner_sha256="a" * 64,
                description="Hero image missing alt text",
            )
        ]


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
                after_snippet='<img class="hero" src="/hero.png" alt="Company hero">',
                wcag_criterion=f.wcag_criterion,
                aoda_section=f.aoda_section,
                component_fingerprint=f.component_fingerprint,
                synthesized_by="deterministic_template",
            )
            for f in findings
        ]
        return (patches, 100, 50)


def _make_client(scanner: object | None = None) -> TestClient:
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=(scanner if scanner is not None else _MockScanner()),  # type: ignore[arg-type]
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    return TestClient(app)


def _org_playbook(**overrides: object) -> Playbook:
    base: dict[str, object] = {
        "playbook_id": "pb_test1",
        "org_id": "org-a",
        "rule_id": "image-alt",
        "title": "Org image-alt guide",
        "summary": "Org-specific guidance",
        "steps": ["Do the org-specific thing"],
        "source": "org",
        "version": 1,
    }
    base.update(overrides)
    return Playbook.model_validate(base)


def _stores() -> list[AuditStore]:
    return [InMemoryAuditStore(), SQLiteAuditStore(":memory:")]


def test_builtin_playbooks_cover_scanner_rules() -> None:
    rule_ids = {p.rule_id for p in BUILTIN_PLAYBOOKS}
    assert "image-alt" in rule_ids
    assert "color-contrast" in rule_ids
    assert "PDF_UNTAGGED_DOCUMENT" in rule_ids
    assert "PDF_MISSING_TAB_ORDER" in rule_ids
    ids = [p.playbook_id for p in BUILTIN_PLAYBOOKS]
    assert len(ids) == len(set(ids))
    for pb in BUILTIN_PLAYBOOKS:
        assert pb.source == "builtin"
        assert pb.steps
        assert pb.wcag_criterion


def test_store_playbook_roundtrip_both_backends() -> None:
    for store in _stores():
        pb = _org_playbook()
        store.save_playbook(pb)
        assert store.get_playbook("org-a", "pb_test1") == pb
        assert store.get_playbook("org-b", "pb_test1") is None
        listed = store.list_playbooks_for_org("org-a", rule_id="image-alt")
        assert [p.playbook_id for p in listed] == ["pb_test1"]
        assert store.list_playbooks_for_org("org-a", rule_id="label") == []
        assert store.delete_playbook("org-b", "pb_test1") is False
        assert store.delete_playbook("org-a", "pb_test1") is True
        assert store.get_playbook("org-a", "pb_test1") is None


def test_store_playbook_outcome_roundtrip_both_backends() -> None:
    for store in _stores():
        outcome = PlaybookOutcome(
            outcome_id="pbo_1",
            org_id="org-a",
            playbook_id="pb_builtin_image-alt",
            playbook_version=1,
            audit_id="audit-1",
            monitor_id="mon-1",
            component_fingerprint="fp-x",
            rule_id="image-alt",
            applied_at_utc=datetime.now(UTC),
            status="applied",
        )
        store.save_playbook_outcome(outcome)
        fetched = store.get_playbook_outcome("org-a", "pbo_1")
        assert fetched == outcome
        assert store.get_playbook_outcome("org-b", "pbo_1") is None
        open_only = store.list_playbook_outcomes(
            "org-a", monitor_id="mon-1", statuses=("applied", "verified_fixed")
        )
        assert [o.outcome_id for o in open_only] == ["pbo_1"]
        by_playbook = store.list_playbook_outcomes(
            "org-a", playbook_id="pb_builtin_image-alt"
        )
        assert len(by_playbook) == 1


def test_effective_playbooks_org_shadows_builtin() -> None:
    store = InMemoryAuditStore()
    effective = effective_playbooks(store, "org-a")
    builtin_ids = {p.playbook_id for p in effective if p.source == "builtin"}
    assert "pb_builtin_image-alt" in builtin_ids

    store.save_playbook(_org_playbook())
    effective = effective_playbooks(store, "org-a")
    image_alt = [p for p in effective if p.rule_id == "image-alt"]
    assert len(image_alt) == 1
    assert image_alt[0].source == "org"
    assert image_alt[0].playbook_id == "pb_test1"

    # Disabled org playbook does not shadow the builtin.
    store.save_playbook(_org_playbook(enabled=False, playbook_id="pb_test2"))
    store.delete_playbook("org-a", "pb_test1")
    effective = effective_playbooks(store, "org-a")
    sources = {p.source for p in effective if p.rule_id == "image-alt"}
    assert sources == {"builtin", "org"}


def test_resolve_playbook_org_then_builtin() -> None:
    store = InMemoryAuditStore()
    assert resolve_playbook(store, "org-a", "pb_builtin_image-alt") is not None
    assert resolve_playbook(store, "org-a", "pb_nope") is None
    store.save_playbook(_org_playbook())
    assert resolve_playbook(store, "org-a", "pb_test1") is not None
    assert resolve_playbook(store, "org-b", "pb_test1") is None


def test_playbook_crud_endpoints() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    # Builtin visible in effective list.
    resp = client.get("/playbooks", headers=headers)
    assert resp.status_code == 200
    rules = {p["rule_id"] for p in resp.json()}
    assert "image-alt" in rules

    create = client.post(
        "/playbooks",
        json={
            "rule_id": "image-alt",
            "title": "Org image-alt playbook",
            "summary": "Custom steps",
            "steps": ["Step one"],
        },
        headers=headers,
    )
    assert create.status_code == 201
    pb = create.json()
    assert pb["source"] == "org"
    assert pb["org_id"] == "org-a"
    assert pb["version"] == 1

    # Duplicate enabled playbook for same rule → 409.
    dup = client.post(
        "/playbooks",
        json={"rule_id": "image-alt", "title": "Another"},
        headers=headers,
    )
    assert dup.status_code == 409

    # Effective list now shows org version instead of builtin for image-alt.
    effective = client.get("/playbooks?rule_id=image-alt", headers=headers).json()
    assert len(effective) == 1
    assert effective[0]["playbook_id"] == pb["playbook_id"]

    # PATCH bumps version.
    patched = client.patch(
        f"/playbooks/{pb['playbook_id']}",
        json={"title": "Renamed", "enabled": False},
        headers=headers,
    )
    assert patched.status_code == 200
    assert patched.json()["version"] == 2
    assert patched.json()["title"] == "Renamed"
    assert patched.json()["enabled"] is False

    # Disabled org playbook no longer shadows builtin.
    effective = client.get("/playbooks?rule_id=image-alt", headers=headers).json()
    sources = {p["source"] for p in effective}
    assert sources == {"builtin", "org"}

    # Builtin is readable but immutable.
    builtin = client.get("/playbooks/pb_builtin_image-alt", headers=headers)
    assert builtin.status_code == 200
    assert client.patch(
        "/playbooks/pb_builtin_image-alt", json={"title": "x"}, headers=headers
    ).status_code == 400
    assert client.delete(
        "/playbooks/pb_builtin_image-alt", headers=headers
    ).status_code == 400

    # Cross-tenant isolation.
    other = _auth_header("org-b")
    assert client.get(f"/playbooks/{pb['playbook_id']}", headers=other).status_code == 404
    assert client.delete(f"/playbooks/{pb['playbook_id']}", headers=other).status_code == 404

    assert client.delete(f"/playbooks/{pb['playbook_id']}", headers=headers).status_code == 200
    assert client.get(f"/playbooks/{pb['playbook_id']}", headers=headers).status_code == 404


def test_apply_playbook_endpoint_and_outcomes() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    audit = client.post(
        "/audits", json={"target_url": "https://example.com"}, headers=headers
    )
    assert audit.status_code == 201
    audit_id = audit.json()["audit_id"]

    monitor = client.post(
        "/monitors", json={"target_url": "https://example.com"}, headers=headers
    )
    assert monitor.status_code == 201
    monitor_id = monitor.json()["monitor_id"]

    # Apply builtin playbook; monitor_id auto-resolves via target_url match.
    applied = client.post(
        f"/audits/{audit_id}/findings/f-1/playbook",
        json={"playbook_id": "pb_builtin_image-alt"},
        headers=headers,
    )
    assert applied.status_code == 201
    outcome = applied.json()
    assert outcome["status"] == "applied"
    assert outcome["rule_id"] == "image-alt"
    assert outcome["component_fingerprint"] == "fp-hero-img"
    assert outcome["monitor_id"] == monitor_id
    assert outcome["playbook_version"] == 1

    # Duplicate application → 409.
    dup = client.post(
        f"/audits/{audit_id}/findings/f-1/playbook",
        json={"playbook_id": "pb_builtin_image-alt"},
        headers=headers,
    )
    assert dup.status_code == 409

    # Rule mismatch → 400; unknown ids → 404.
    mismatch = client.post(
        f"/audits/{audit_id}/findings/f-1/playbook",
        json={"playbook_id": "pb_builtin_label"},
        headers=headers,
    )
    assert mismatch.status_code == 400
    assert (
        client.post(
            f"/audits/{audit_id}/findings/f-1/playbook",
            json={"playbook_id": "pb_nope"},
            headers=headers,
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/audits/{audit_id}/findings/f-nope/playbook",
            json={"playbook_id": "pb_builtin_image-alt"},
            headers=headers,
        ).status_code
        == 404
    )

    # Outcomes endpoint reports stats.
    outcomes = client.get(
        "/playbooks/pb_builtin_image-alt/outcomes", headers=headers
    )
    assert outcomes.status_code == 200
    body = outcomes.json()
    assert body["total"] == 1
    assert body["stats"]["by_status"] == {"applied": 1}
    assert body["stats"]["holds_rate"] is None
    assert body["outcomes"][0]["outcome_id"] == outcome["outcome_id"]

    # Cross-tenant cannot see the outcome.
    other = _auth_header("org-b")
    assert (
        client.get("/playbooks/pb_builtin_image-alt/outcomes", headers=other).json()["total"]
        == 0
    )


def test_derive_playbook_outcomes_transitions() -> None:
    store = InMemoryAuditStore()
    now = datetime.now(UTC)
    outcome = PlaybookOutcome(
        outcome_id="pbo_1",
        org_id="org-a",
        playbook_id="pb_builtin_image-alt",
        playbook_version=1,
        audit_id="audit-1",
        monitor_id="mon-1",
        component_fingerprint="fp-x",
        rule_id="image-alt",
        applied_at_utc=now,
        status="applied",
    )
    store.save_playbook_outcome(outcome)
    record = MonitorRunRecord(
        run_id="run-1",
        org_id="org-a",
        monitor_id="mon-1",
        run_at_utc=now,
        run_outcome="success",
    )

    fixed_diff = DiffReport(
        baseline_audit_id="a0",
        current_audit_id="a1",
        fixed=[
            DiffItem(
                component_fingerprint="fp-x",
                rule_id="image-alt",
                status="FIXED",
                target_selector="img.x",
                target_url="https://example.com",
            )
        ],
    )
    changed = derive_playbook_outcomes(store, "org-a", "mon-1", fixed_diff, record, now=now)
    assert len(changed) == 1
    assert changed[0].status == "verified_fixed"
    assert changed[0].evidence_run_id == "run-1"
    assert changed[0].resolved_at_utc == now

    # A later regression on the same pair flips it to recurred.
    regressed_diff = DiffReport(
        baseline_audit_id="a1",
        current_audit_id="a2",
        new_regressions=[
            DiffItem(
                component_fingerprint="fp-x",
                rule_id="image-alt",
                status="NEW_REGRESSION",
                target_selector="img.x",
                target_url="https://example.com",
            )
        ],
    )
    record2 = record.model_copy(update={"run_id": "run-2"})
    changed = derive_playbook_outcomes(
        store, "org-a", "mon-1", regressed_diff, record2, now=now
    )
    assert len(changed) == 1
    assert changed[0].status == "recurred"

    # Recurred is terminal — further diffs do not reopen it.
    changed = derive_playbook_outcomes(store, "org-a", "mon-1", fixed_diff, record, now=now)
    assert changed == []
    assert store.get_playbook_outcome("org-a", "pbo_1").status == "recurred"  # type: ignore[union-attr]


def test_dismissed_outcome_is_not_derived() -> None:
    store = InMemoryAuditStore()
    now = datetime.now(UTC)
    store.save_playbook_outcome(
        PlaybookOutcome(
            outcome_id="pbo_d",
            org_id="org-a",
            playbook_id="pb_builtin_image-alt",
            playbook_version=1,
            audit_id="audit-1",
            monitor_id="mon-1",
            component_fingerprint="fp-x",
            rule_id="image-alt",
            applied_at_utc=now,
            status="dismissed",
        )
    )
    diff = DiffReport(
        baseline_audit_id="a0",
        current_audit_id="a1",
        fixed=[
            DiffItem(
                component_fingerprint="fp-x",
                rule_id="image-alt",
                status="FIXED",
                target_selector="img.x",
                target_url="https://example.com",
            )
        ],
    )
    record = MonitorRunRecord(
        run_id="run-1",
        org_id="org-a",
        monitor_id="mon-1",
        run_at_utc=now,
        run_outcome="success",
    )
    assert derive_playbook_outcomes(store, "org-a", "mon-1", diff, record, now=now) == []


def test_monitor_run_derives_outcomes_end_to_end() -> None:
    """Full loop: apply → monitor run fixes finding → outcome verified_fixed."""

    class _PhasedScanner:
        def __init__(self) -> None:
            self.calls = 0

        def scan(self, target: str) -> list[FindingEvidence]:
            self.calls += 1
            if self.calls > 1:
                return []
            return [
                FindingEvidence(
                    finding_id="f-x",
                    source="axe-core",
                    rule_id="image-alt",
                    severity="critical",
                    wcag_criterion="WCAG 2.1 SC 1.1.1",
                    aoda_section="AODA IASR s.14(4)",
                    target_url=target,
                    target_selector="img.x",
                    raw_snippet='<img class="x" src="/x.png">',
                    component_fingerprint="fp-x",
                    raw_scanner_sha256="d" * 64,
                    description="Missing alt",
                )
            ]

    client = _make_client(scanner=_PhasedScanner())
    headers = _auth_header("org-a")

    monitor = client.post(
        "/monitors", json={"target_url": "https://example.com"}, headers=headers
    ).json()
    monitor_id = monitor["monitor_id"]

    run1 = client.post(f"/monitors/{monitor_id}/run", headers=headers).json()
    audit_id = run1["audit"]["audit_id"]

    applied = client.post(
        f"/audits/{audit_id}/findings/f-x/playbook",
        json={"playbook_id": "pb_builtin_image-alt"},
        headers=headers,
    )
    assert applied.status_code == 201
    assert applied.json()["monitor_id"] == monitor_id

    # Second run: finding gone → FIXED → outcome verified_fixed.
    run2 = client.post(f"/monitors/{monitor_id}/run", headers=headers).json()
    assert run2["diff"]["fixed"][0]["component_fingerprint"] == "fp-x"

    outcomes = client.get(
        "/playbooks/pb_builtin_image-alt/outcomes", headers=headers
    ).json()
    assert outcomes["stats"]["by_status"] == {"verified_fixed": 1}
    assert outcomes["stats"]["holds_rate"] == 1.0
    assert outcomes["outcomes"][0]["evidence_run_id"] == run2["run_record"]["run_id"]


def test_dismiss_playbook_outcome_endpoint() -> None:
    """Open outcomes can be dismissed (terminal); terminal ones 409."""
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=_MockScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    client = TestClient(app)
    headers = _auth_header("org-a")

    pb = client.post(
        "/playbooks",
        json={
            "rule_id": "image-alt",
            "title": "Alt text runbook",
            "summary": "Add alt attributes.",
            "steps": ["Locate img", "Add alt"],
        },
        headers=headers,
    ).json()
    playbook_id = pb["playbook_id"]

    outcome = PlaybookOutcome(
        outcome_id="out-1",
        org_id="org-a",
        playbook_id=playbook_id,
        playbook_version=1,
        audit_id="audit-x",
        monitor_id=None,
        component_fingerprint="fp-1",
        rule_id="image-alt",
        applied_at_utc=datetime.now(UTC),
        status="applied",
    )
    store: AuditStore = app.state.store
    store.save_playbook_outcome(outcome)

    dismissed = client.post(
        f"/playbook-outcomes/{outcome.outcome_id}/dismiss", headers=headers
    )
    assert dismissed.status_code == 200
    assert dismissed.json()["status"] == "dismissed"
    assert dismissed.json()["resolved_at_utc"] is not None

    again = client.post(
        f"/playbook-outcomes/{outcome.outcome_id}/dismiss", headers=headers
    )
    assert again.status_code == 409

    # Cross-tenant: org-b cannot see or dismiss org-a's outcome.
    other = _auth_header("org-b")
    cross = client.post(
        f"/playbook-outcomes/{outcome.outcome_id}/dismiss", headers=other
    )
    assert cross.status_code == 404


def test_list_playbook_outcomes_endpoint_filters() -> None:
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=_MockScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    client = TestClient(app)
    headers = _auth_header("org-a")

    pb = client.post(
        "/playbooks",
        json={
            "rule_id": "image-alt",
            "title": "Alt text runbook",
            "summary": "Add alt attributes.",
            "steps": ["Locate img", "Add alt"],
        },
        headers=headers,
    ).json()
    store: AuditStore = app.state.store
    for i, status_value in enumerate(("applied", "verified_fixed", "dismissed")):
        store.save_playbook_outcome(
            PlaybookOutcome(
                outcome_id=f"out-{i}",
                org_id="org-a",
                playbook_id=pb["playbook_id"],
                playbook_version=1,
                audit_id="audit-x",
                monitor_id=None,
                component_fingerprint=f"fp-{i}",
                rule_id="image-alt",
                applied_at_utc=datetime.now(UTC),
                status=status_value,  # type: ignore[arg-type]
            )
        )

    all_outcomes = client.get("/playbook-outcomes", headers=headers)
    assert all_outcomes.status_code == 200
    assert len(all_outcomes.json()) == 3

    filtered = client.get(
        f"/playbook-outcomes?playbook_id={pb['playbook_id']}&status=applied",
        headers=headers,
    )
    assert [o["outcome_id"] for o in filtered.json()] == ["out-0"]

    unauth = client.get("/playbook-outcomes")
    assert unauth.status_code == 401
