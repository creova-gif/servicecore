"""Tests for org digest reports (GET /digest, GET /digest/markdown)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from servicecore.api import create_app, mint_auth_token
from servicecore.digest import build_org_digest, render_digest_markdown
from servicecore.schemas import (
    FindingEvidence,
    RemediationPatch,
)
from servicecore.store import AuditStore, InMemoryAuditStore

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
                after_snippet='<img class="hero" src="/hero.png" alt="x">',
                wcag_criterion=f.wcag_criterion,
                aoda_section=f.aoda_section,
                component_fingerprint=f.component_fingerprint,
                synthesized_by="deterministic_template",
            )
            for f in findings
        ]
        return (patches, 100, 50)


def _make_client() -> TestClient:
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=_MockScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    return TestClient(app)


def _populate(client: TestClient, headers: dict[str, str]) -> None:
    client.post("/audits", json={"target_url": "https://example.com"}, headers=headers)
    monitor = client.post(
        "/monitors", json={"target_url": "https://example.com"}, headers=headers
    ).json()
    client.post(f"/monitors/{monitor['monitor_id']}/run", headers=headers)


def test_digest_endpoint_empty_org() -> None:
    client = _make_client()
    headers = _auth_header("org-empty")

    resp = client.get("/digest?days=30", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["org_id"] == "org-empty"
    assert body["window_days"] == 30
    assert body["audits_created"] == 0
    assert body["monitor_runs"] == 0
    assert body["incidents"] == []
    assert body["top_rules"] == []
    assert body["playbook_outcomes_by_status"] == {}
    assert body["playbook_holds_rate"] is None
    assert body["capped"] is False
    assert body["report_version"]


def test_digest_endpoint_populated() -> None:
    client = _make_client()
    headers = _auth_header("org-a")
    _populate(client, headers)

    resp = client.get("/digest?days=30", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    # POST /audits + the monitor run's audit bundle = 2 audits.
    assert body["audits_created"] == 2
    assert body["total_findings"] == 2
    assert body["pending_findings"] == 2
    assert body["monitor_runs"] == 1
    assert body["monitor_success_rate"] == 1.0
    assert body["top_rules"][0]["rule_id"] == "image-alt"


def test_digest_markdown_endpoint() -> None:
    client = _make_client()
    headers = _auth_header("org-md")
    _populate(client, headers)

    resp = client.get("/digest/markdown?days=30", headers=headers)
    assert resp.status_code == 200
    assert "text/markdown" in resp.headers["content-type"]
    text = resp.text
    assert "# ServiceCore Operational Digest" in text
    assert "## Scope & Method" in text
    assert "## Audit Operations" in text
    assert "## Monitor Reliability" in text
    assert "## Incident History" in text
    assert "## Service Knowledge" in text
    assert "## Playbook Outcomes" in text
    assert "## Limitations" in text
    assert "not a certification" in text
    assert "ServiceCore v" in text


def test_digest_tenant_isolation() -> None:
    client = _make_client()
    _populate(client, _auth_header("org-a"))

    other = client.get("/digest?days=30", headers=_auth_header("org-b"))
    assert other.status_code == 200
    assert other.json()["audits_created"] == 0
    assert other.json()["monitor_runs"] == 0

    unauth = client.get("/digest")
    assert unauth.status_code == 401


def test_build_org_digest_direct() -> None:
    store: AuditStore = InMemoryAuditStore()
    digest = build_org_digest(store, "org-x", days=7)
    assert digest.org_id == "org-x"
    assert digest.window_days == 7
    markdown = render_digest_markdown(digest)
    assert "org-x" in markdown
