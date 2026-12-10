"""Tests for dependency-intelligence crawl graphs (ADR-004): persistence,
GET /audits/{id}/graph, per-audit impact, and the component registry."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from servicecore.api import (
    InMemoryAuditStore,
    SQLiteAuditStore,
    create_app,
    mint_auth_token,
)
from servicecore.crawler import extract_crawl_graph
from servicecore.schemas import (
    AuditBundle,
    ComponentRegistryEntry,
    CrawlGraph,
    FindingEvidence,
    GraphEdge,
    GraphNode,
    RemediationPatch,
)
from servicecore.store import AuditStore

_AUTH_SECRET = "test-auth-secret-32-bytes-minimum"


def _auth_header(org_id: str, sub: str = "user-1") -> dict[str, str]:
    token = mint_auth_token(org_id=org_id, sub=sub, secret=_AUTH_SECRET)
    return {"Authorization": f"Bearer {token}"}


class _MockScanner:
    def __init__(self, last_graph: CrawlGraph | None = None) -> None:
        self.last_graph = last_graph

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


def _stores() -> list[AuditStore]:
    return [InMemoryAuditStore(), SQLiteAuditStore(":memory:")]


def _graph(audit_id: str = "aud-1", org_id: str = "org-a") -> CrawlGraph:
    return CrawlGraph(
        audit_id=audit_id,
        org_id=org_id,
        root_url="https://example.com",
        nodes=[
            GraphNode(url="https://example.com", kind="html_page", scanned=True),
            GraphNode(url="https://example.com/about", kind="html_page", scanned=False),
            GraphNode(url="https://example.com/spec.pdf", kind="pdf", scanned=True),
        ],
        edges=[
            GraphEdge(
                source_url="https://example.com",
                target_url="https://example.com/about",
                kind="html_link",
            ),
            GraphEdge(
                source_url="https://example.com",
                target_url="https://example.com/spec.pdf",
                kind="pdf_link",
            ),
        ],
        crawled_at_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_store_graph_roundtrip_and_tenant_isolation() -> None:
    for store in _stores():
        store.save_audit_graph(_graph())
        fetched = store.get_audit_graph("org-a", "aud-1")
        assert fetched is not None
        assert fetched.root_url == "https://example.com"
        assert len(fetched.nodes) == 3
        assert len(fetched.edges) == 2
        assert store.get_audit_graph("org-b", "aud-1") is None
        assert store.get_audit_graph("org-a", "aud-missing") is None
        store.save_audit_graph(_graph(org_id="org-b"))
        assert store.get_audit_graph("org-b", "aud-1") is not None


def test_extract_crawl_graph_rebinds_bundle_ids() -> None:
    scanner = _MockScanner(last_graph=_graph())
    bundle = AuditBundle(
        audit_id="aud-new",
        org_id="org-x",
        target_url="https://example.com",
        findings=[],
    )
    graph = extract_crawl_graph(scanner, bundle)
    assert graph.audit_id == "aud-new"
    assert graph.org_id == "org-x"
    assert len(graph.edges) == 2


def test_extract_crawl_graph_fallback_single_node() -> None:
    bundle = AuditBundle(
        audit_id="aud-1",
        org_id="org-a",
        target_url="https://example.com",
        findings=[],
    )
    graph = extract_crawl_graph(_MockScanner(), bundle)
    assert graph.audit_id == "aud-1"
    assert [n.url for n in graph.nodes] == ["https://example.com"]
    assert graph.edges == []


def _client(scanner: _MockScanner | None = None) -> TestClient:
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=scanner or _MockScanner(),
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    return TestClient(app)


def test_post_audit_persists_and_serves_graph() -> None:
    client = _client(_MockScanner(last_graph=_graph()))
    headers = _auth_header("org-a")
    audit = client.post(
        "/audits", json={"target_url": "https://example.com"}, headers=headers
    )
    assert audit.status_code == 201
    audit_id = audit.json()["audit_id"]

    resp = client.get(f"/audits/{audit_id}/graph", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["audit_id"] == audit_id
    assert body["org_id"] == "org-a"
    assert body["root_url"] == "https://example.com"
    assert len(body["nodes"]) == 3
    assert len(body["edges"]) == 2

    other = client.get(f"/audits/{audit_id}/graph", headers=_auth_header("org-b"))
    assert other.status_code == 404


def test_graph_endpoint_404_for_unknown_audit() -> None:
    client = _client()
    resp = client.get("/audits/aud-nope/graph", headers=_auth_header("org-a"))
    assert resp.status_code == 404


def test_audit_impact_endpoint() -> None:
    client = _client()
    headers = _auth_header("org-a")
    audit = client.post(
        "/audits", json={"target_url": "https://example.com"}, headers=headers
    ).json()
    resp = client.get(f"/audits/{audit['audit_id']}/impact", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["audit_id"] == audit["audit_id"]
    assert body["target_url"] == "https://example.com"
    assert len(body["rules"]) == 1
    rule = body["rules"][0]
    assert rule["rule_id"] == "image-alt"
    assert rule["findings"] == 1
    assert rule["worst_severity"] == "critical"


def test_component_registry_aggregates_across_audits() -> None:
    client = _client()
    headers = _auth_header("org-a")
    for _ in range(2):
        client.post(
            "/audits", json={"target_url": "https://example.com"}, headers=headers
        )
    resp = client.get("/knowledge/components", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    entry = body["components"][0]
    assert entry["component_fingerprint"] == "fp-hero-img"
    assert entry["audits_affected"] == 2
    assert entry["rule_ids"] == ["image-alt"]
    assert entry["pages_affected"] == 1

    filtered = client.get(
        "/knowledge/components?rule_id=label", headers=headers
    )
    assert filtered.json()["total"] == 0

    other_org = client.get(
        "/knowledge/components", headers=_auth_header("org-b")
    )
    assert other_org.json()["total"] == 0


def _bundle(audit_id: str, org_id: str = "org-a") -> AuditBundle:
    return AuditBundle(
        audit_id=audit_id,
        org_id=org_id,
        target_url="https://example.com",
        findings=[
            FindingEvidence(
                finding_id=f"{audit_id}-f1",
                source="axe-core",
                rule_id="image-alt",
                severity="critical",
                wcag_criterion="WCAG 2.1 SC 1.1.1 Non-text Content",
                aoda_section="AODA IASR s.14(4)",
                target_url="https://example.com",
                target_selector="img.hero",
                raw_snippet='<img class="hero" src="/hero.png">',
                component_fingerprint="fp-hero-img",
                raw_scanner_sha256="a" * 64,
                description="Hero image missing alt text",
            )
        ],
    )


def test_component_registry_store_roundtrip() -> None:
    for store in _stores():
        entry = ComponentRegistryEntry(
            org_id="org-a",
            component_fingerprint="fp-1",
            rule_ids=["image-alt"],
            audit_ids=["aud-1"],
            pages=["https://example.com"],
        )
        store.save_component_registry_entry(entry)
        fetched = store.get_component_registry_entry("org-a", "fp-1")
        assert fetched is not None
        assert fetched.audit_ids == ["aud-1"]
        assert store.get_component_registry_entry("org-a", "fp-missing") is None
        assert store.get_component_registry_entry("org-b", "fp-1") is None
        assert len(store.list_component_registry_entries("org-a")) == 1
        assert store.list_component_registry_entries("org-b") == []


def test_component_registry_recorded_at_ingest_and_decremented_on_delete() -> None:
    client = _client()
    headers = _auth_header("org-a")
    audit_ids = [
        client.post(
            "/audits", json={"target_url": "https://example.com"}, headers=headers
        ).json()["audit_id"]
        for _ in range(2)
    ]

    resp = client.get("/knowledge/components", headers=headers)
    entry = resp.json()["components"][0]
    assert entry["audits_affected"] == 2

    deleted = client.delete(f"/audits/{audit_ids[0]}", headers=headers)
    assert deleted.status_code == 200

    resp = client.get("/knowledge/components", headers=headers)
    entry = resp.json()["components"][0]
    assert entry["audits_affected"] == 1
    # pages are cumulative — retained after the contributing audit is deleted
    assert entry["pages_affected"] == 1


def test_component_registry_backfills_preexisting_audits() -> None:
    for store in _stores():
        store.save(_bundle("aud-1"))
        store.save(_bundle("aud-2"))
        app = create_app(
            auth_secret=_AUTH_SECRET,
            store=store,
            scanner=_MockScanner(),
            synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
        )
        client = TestClient(app)
        resp = client.get("/knowledge/components", headers=_auth_header("org-a"))
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 1
        entry = body["components"][0]
        assert entry["component_fingerprint"] == "fp-hero-img"
        assert entry["audits_affected"] == 2
        # backfill persisted — subsequent reads don't recompute
        assert len(store.list_component_registry_entries("org-a")) == 1
