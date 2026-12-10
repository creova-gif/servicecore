"""Tests for org defensibility reports (GET /defensibility, /defensibility/markdown)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from servicecore.api import create_app, mint_auth_token
from servicecore.defensibility import build_org_defensibility
from servicecore.playbooks import BUILTIN_PLAYBOOKS
from servicecore.schemas import (
    FindingEvidence,
    RemediationPatch,
)
from servicecore.store import InMemoryAuditStore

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


def test_defensibility_endpoint_empty_org() -> None:
    client = _make_client()
    headers = _auth_header("org-def-empty")

    resp = client.get("/defensibility?days=30", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["org_id"] == "org-def-empty"
    assert body["window_days"] == 30
    assert body["audits_in_window"] == 0
    assert body["signed_audits_in_window"] == 0
    assert body["monitor_runs"] == 0
    assert body["policies_total"] == 0
    assert body["policy_evaluations"] == 0
    assert body["playbook_outcomes_by_status"] == {}
    assert body["monitors_total"] == 0
    assert body["monitors_with_webhook"] == 0
    assert body["capped"] is False
    assert body["report_version"]

    benchmark = body["benchmark"]
    assert benchmark["corpus"] == "smb-accessibility-benchmark-v2"
    assert benchmark["sites_evaluated"] == 16
    assert benchmark["precision"] == 1.0
    assert benchmark["recall"] == 1.0
    assert benchmark["unverified_claims"] == 0
    assert benchmark["gate_passed"] is True


def test_defensibility_playbooks_include_builtins() -> None:
    store = InMemoryAuditStore()
    report = build_org_defensibility(store, "org-x", days=30)
    assert report.playbooks_total == len(BUILTIN_PLAYBOOKS)


def test_defensibility_endpoint_populated() -> None:
    client = _make_client()
    headers = _auth_header("org-def-a")
    _populate(client, headers)

    # A strict policy turns the critical image-alt finding into a fail verdict.
    client.post(
        "/policies",
        json={
            "name": "no-critical",
            "rules": [
                {
                    "rule_id": "image-alt",
                    "max_open_severity": "minor",
                    "required": True,
                }
            ],
        },
        headers=headers,
    )
    # Re-audit so the new policy evaluates the fresh bundle at ingest.
    client.post("/audits", json={"target_url": "https://example.com"}, headers=headers)

    resp = client.get("/defensibility?days=30", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    # POST /audits x2 + monitor run audit = 3 audits in window.
    assert body["audits_in_window"] == 3
    assert body["findings_in_window"] == 3
    assert body["rules_tracked"] == 1
    assert body["components_tracked"] == 1
    assert body["monitor_runs"] == 1
    assert body["monitor_success_rate"] == 1.0
    assert body["policies_total"] == 1
    assert body["policies_enabled"] == 1
    assert body["policy_evaluations"] >= 1
    assert body["policy_verdicts"].get("fail", 0) >= 1
    assert body["playbooks_total"] == len(BUILTIN_PLAYBOOKS)
    assert body["monitors_total"] == 1


def test_defensibility_markdown_endpoint() -> None:
    client = _make_client()
    headers = _auth_header("org-def-md")
    _populate(client, headers)

    resp = client.get("/defensibility/markdown?days=30", headers=headers)
    assert resp.status_code == 200
    assert "text/markdown" in resp.headers["content-type"]
    text = resp.text
    assert "# ServiceCore Defensibility Report" in text
    assert "## Scope & Method" in text
    assert "## Knowledge Depth" in text
    assert "## Operational Reliability" in text
    assert "## Policy Verification" in text
    assert "## Remediation Outcomes" in text
    assert "## Integration Coverage" in text
    assert "## Validation" in text
    assert "## Limitations" in text
    assert "not a certification" in text
    assert "smb-accessibility-benchmark-v2" in text
    assert "ServiceCore v" in text


def test_defensibility_tenant_isolation() -> None:
    client = _make_client()
    headers_a = _auth_header("org-def-iso-a")
    headers_b = _auth_header("org-def-iso-b")
    _populate(client, headers_a)

    resp_a = client.get("/defensibility?days=30", headers=headers_a)
    resp_b = client.get("/defensibility?days=30", headers=headers_b)
    assert resp_a.status_code == 200
    assert resp_b.status_code == 200
    assert resp_a.json()["audits_in_window"] == 2
    assert resp_b.json()["audits_in_window"] == 0
    assert resp_b.json()["monitors_total"] == 0


def test_defensibility_requires_auth() -> None:
    client = _make_client()
    assert client.get("/defensibility").status_code == 401
    assert client.get("/defensibility/markdown").status_code == 401
