"""Tests for policy verification v1 (ADR-003): evaluation semantics, store,
CRUD, ingest-time evaluation, and version-bump re-evaluation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from servicecore.api import InMemoryAuditStore, SQLiteAuditStore, create_app, mint_auth_token
from servicecore.policies import (
    evaluate_org_policies,
    evaluate_policy_for_audit,
    known_rule_ids,
)
from servicecore.schemas import (
    AuditBundle,
    FindingEvidence,
    Policy,
    PolicyRule,
    RemediationPatch,
    SeverityLevel,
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


def _make_client() -> TestClient:
    app = create_app(
        auth_secret=_AUTH_SECRET,
        scanner=_MockScanner(),  # type: ignore[arg-type]
        synthesizer=_MockSynthesizer(),  # type: ignore[arg-type]
    )
    return TestClient(app)


def _finding(
    rule_id: str = "image-alt",
    severity: SeverityLevel = "critical",
    fp: str = "fp-1",
) -> FindingEvidence:
    return FindingEvidence(
        finding_id=f"f-{fp}",
        source="axe-core",
        rule_id=rule_id,
        severity=severity,
        wcag_criterion="WCAG 2.1 SC 1.1.1 Non-text Content",
        aoda_section="AODA IASR s.14(4)",
        target_url="https://example.com",
        target_selector="img.hero",
        raw_snippet='<img src="/hero.png">',
        component_fingerprint=fp,
        raw_scanner_sha256="b" * 64,
    )


def _bundle(*findings: FindingEvidence, audit_id: str = "audit-1") -> AuditBundle:
    return AuditBundle(
        audit_id=audit_id,
        org_id="org-a",
        target_url="https://example.com",
        findings=list(findings),
    )


def _policy(*rules: PolicyRule, **overrides: object) -> Policy:
    base: dict[str, object] = {
        "policy_id": "pol_test1",
        "org_id": "org-a",
        "name": "Test policy",
        "rules": list(rules),
    }
    base.update(overrides)
    return Policy.model_validate(base)


def _stores() -> list[AuditStore]:
    return [InMemoryAuditStore(), SQLiteAuditStore(":memory:")]


def test_known_rule_ids_cover_scanner_rules() -> None:
    known = known_rule_ids()
    assert "image-alt" in known
    assert "color-contrast" in known
    assert "PDF_UNTAGGED_DOCUMENT" in known


def test_evaluate_policy_for_audit_semantics() -> None:
    bundle = _bundle(
        _finding(rule_id="image-alt", severity="critical", fp="fp-1"),
        _finding(rule_id="label", severity="minor", fp="fp-2"),
    )
    policy = _policy(
        PolicyRule(rule_id="image-alt", max_open_severity="serious"),
        PolicyRule(rule_id=None, max_open_severity="minor", required=False),
    )
    evaluation = evaluate_policy_for_audit(policy, bundle, monitor_id="mon-1")
    assert evaluation.status == "fail"
    assert evaluation.policy_version == 1
    assert evaluation.monitor_id == "mon-1"
    assert len(evaluation.clause_results) == 2
    image_clause, wildcard_clause = evaluation.clause_results
    assert image_clause.status == "fail"
    assert image_clause.matched_findings == 1
    assert image_clause.worst_severity == "critical"
    # Wildcard clause matches all findings; the critical finding exceeds the
    # 'minor' ceiling → informational violation (required=False → warn, not fail)
    assert wildcard_clause.status == "fail"
    assert wildcard_clause.matched_findings == 2
    assert wildcard_clause.worst_severity == "critical"


def test_evaluate_policy_warn_and_pass() -> None:
    bundle = _bundle(_finding(severity="serious", fp="fp-1"))
    warn_policy = _policy(
        PolicyRule(rule_id=None, max_open_severity="moderate", required=False)
    )
    warn_eval = evaluate_policy_for_audit(warn_policy, bundle)
    assert warn_eval.status == "warn"
    assert warn_eval.clause_results[0].status == "fail"

    pass_policy = _policy(
        PolicyRule(rule_id=None, max_open_severity="critical")
    )
    pass_eval = evaluate_policy_for_audit(pass_policy, bundle)
    assert pass_eval.status == "pass"

    empty_policy = _policy()
    empty_eval = evaluate_policy_for_audit(empty_policy, bundle)
    assert empty_eval.status == "pass"
    assert empty_eval.clause_results == []


def test_store_policy_and_evaluation_roundtrip_both_backends() -> None:
    for store in _stores():
        policy = _policy(
            PolicyRule(rule_id="image-alt", max_open_severity="serious")
        )
        store.save_policy(policy)
        assert store.get_policy("org-a", "pol_test1") == policy
        assert store.get_policy("org-b", "pol_test1") is None
        listed = store.list_policies_for_org("org-a")
        assert [p.policy_id for p in listed] == ["pol_test1"]
        assert store.list_policies_for_org("org-a", enabled_only=True)

        bundle = _bundle(_finding())
        store.save(bundle)
        evaluations = evaluate_org_policies(store, bundle)
        assert len(evaluations) == 1
        eval_row = evaluations[0]
        assert eval_row.status == "fail"
        assert eval_row.policy_version == 1

        by_policy = store.list_policy_evaluations("org-a", policy_id="pol_test1")
        assert [e.evaluation_id for e in by_policy] == [eval_row.evaluation_id]
        by_audit = store.list_policy_evaluations("org-a", audit_id="audit-1")
        assert len(by_audit) == 1
        by_status = store.list_policy_evaluations("org-a", statuses=("pass",))
        assert by_status == []
        by_status_fail = store.list_policy_evaluations("org-a", statuses=("fail",))
        assert len(by_status_fail) == 1
        # Tenant isolation
        assert store.list_policy_evaluations("org-b", audit_id="audit-1") == []
        assert store.list_policies_for_org("org-b") == []

        assert store.delete_policy("org-b", "pol_test1") is False
        assert store.delete_policy("org-a", "pol_test1") is True
        assert store.get_policy("org-a", "pol_test1") is None


def test_disabled_policy_skipped_at_ingest() -> None:
    for store in _stores():
        policy = _policy(
            PolicyRule(rule_id=None, max_open_severity="minor"),
            enabled=False,
        )
        store.save_policy(policy)
        bundle = _bundle(_finding())
        store.save(bundle)
        assert evaluate_org_policies(store, bundle) == []


def test_policy_crud_and_ingest_evaluation() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    create = client.post(
        "/policies",
        headers=headers,
        json={
            "name": "No critical findings",
            "description": "Fail on any critical-severity finding",
            "rules": [
                {"rule_id": None, "max_open_severity": "serious"},
            ],
        },
    )
    assert create.status_code == 201, create.text
    policy = create.json()
    assert policy["version"] == 1
    assert policy["org_id"] == "org-a"

    audit = client.post(
        "/audits",
        headers=headers,
        json={"target_url": "https://example.com", "audit_price_usd": 10.0},
    )
    assert audit.status_code == 201, audit.text
    audit_id = audit.json()["audit_id"]

    evals = client.get(
        f"/audits/{audit_id}/policy-evaluations", headers=headers
    )
    assert evals.status_code == 200
    rows = evals.json()
    assert len(rows) == 1
    assert rows[0]["status"] == "fail"  # critical > serious threshold
    assert rows[0]["policy_version"] == 1
    assert rows[0]["clause_results"][0]["matched_findings"] == 1

    by_policy = client.get(
        f"/policies/{policy['policy_id']}/evaluations", headers=headers
    )
    assert by_policy.status_code == 200
    assert len(by_policy.json()) == 1

    # Tenant isolation: org-b sees nothing
    other = _auth_header("org-b")
    assert client.get("/policies", headers=other).json() == []
    assert (
        client.get(
            f"/policies/{policy['policy_id']}/evaluations", headers=other
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/audits/{audit_id}/policy-evaluations", headers=other
        ).status_code
        == 404
    )


def test_policy_patch_bumps_version_and_reevaluates() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    policy = client.post(
        "/policies",
        headers=headers,
        json={
            "name": "Strict",
            "rules": [{"rule_id": None, "max_open_severity": "critical"}],
        },
    ).json()
    audit = client.post(
        "/audits",
        headers=headers,
        json={"target_url": "https://example.com", "audit_price_usd": 10.0},
    ).json()

    patched = client.patch(
        f"/policies/{policy['policy_id']}",
        headers=headers,
        json={
            "rules": [{"rule_id": None, "max_open_severity": "serious"}],
        },
    )
    assert patched.status_code == 200
    assert patched.json()["version"] == 2

    evals = client.get(
        f"/audits/{audit['audit_id']}/policy-evaluations",
        headers=headers,
    ).json()
    versions = {e["policy_version"]: e["status"] for e in evals}
    assert versions[1] == "pass"  # critical threshold: critical finding passes
    assert versions[2] == "fail"  # serious threshold: critical finding fails


def test_policy_validation_and_delete() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    bad = client.post(
        "/policies",
        headers=headers,
        json={
            "name": "Bad rule",
            "rules": [{"rule_id": "not-a-real-rule", "max_open_severity": "serious"}],
        },
    )
    assert bad.status_code == 400

    created = client.post(
        "/policies",
        headers=headers,
        json={"name": "P", "rules": []},
    )
    policy_id = created.json()["policy_id"]
    assert client.delete(f"/policies/{policy_id}", headers=headers).status_code == 200
    assert client.get(f"/policies/{policy_id}", headers=headers).status_code == 404
    assert (
        client.delete("/policies/pol_missing", headers=headers).status_code == 404
    )


def test_single_default_policy_enforced() -> None:
    client = _make_client()
    headers = _auth_header("org-a")

    first = client.post(
        "/policies",
        headers=headers,
        json={"name": "First", "is_default": True, "rules": []},
    ).json()
    second = client.post(
        "/policies",
        headers=headers,
        json={"name": "Second", "is_default": True, "rules": []},
    ).json()

    policies = {p["policy_id"]: p for p in client.get("/policies", headers=headers).json()}
    assert policies[first["policy_id"]]["is_default"] is False
    assert policies[second["policy_id"]]["is_default"] is True
