"""Admin token API: mint/list/revoke, revocation enforcement, store backends."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from servicecore.api import SQLiteAuditStore, create_app, mint_auth_token
from servicecore.schemas import IssuedApiToken
from servicecore.store import InMemoryAuditStore

_AUTH_SECRET = "test-auth-secret-32-bytes-minimum"
_ADMIN_KEY = "test-admin-key-0123456789"


def _make_client(admin_key: str | None = _ADMIN_KEY, **kwargs: object) -> TestClient:
    app = create_app(auth_secret=_AUTH_SECRET, admin_key=admin_key, **kwargs)  # type: ignore[arg-type]
    return TestClient(app)


def _admin_headers(key: str = _ADMIN_KEY) -> dict[str, str]:
    return {"X-ServiceCore-Admin-Key": key}


def test_admin_endpoints_unconfigured_returns_503() -> None:
    client = _make_client(admin_key=None)
    resp = client.post(
        "/admin/tokens",
        headers=_admin_headers(),
        json={"org_id": "org_a", "sub": "user@x.com"},
    )
    assert resp.status_code == 503


def test_admin_endpoints_reject_bad_key() -> None:
    client = _make_client()
    resp = client.post(
        "/admin/tokens",
        headers=_admin_headers("wrong-key"),
        json={"org_id": "org_a", "sub": "user@x.com"},
    )
    assert resp.status_code == 401
    resp = client.get("/admin/tokens", params={"org_id": "org_a"})
    assert resp.status_code == 401
    resp = client.delete("/admin/tokens/abc")
    assert resp.status_code == 401


def test_tenant_token_cannot_call_admin_api() -> None:
    client = _make_client()
    tenant_token = mint_auth_token("org_a", "user@x.com", _AUTH_SECRET)
    resp = client.post(
        "/admin/tokens",
        headers={"Authorization": f"Bearer {tenant_token}"},
        json={"org_id": "org_a", "sub": "user@x.com"},
    )
    assert resp.status_code == 401


def test_mint_list_revoke_lifecycle() -> None:
    client = _make_client()

    mint = client.post(
        "/admin/tokens",
        headers=_admin_headers(),
        json={"org_id": "org_acme", "sub": "eng@acme.com", "ttl_seconds": 3600},
    )
    assert mint.status_code == 200
    body = mint.json()
    assert body["org_id"] == "org_acme"
    assert body["sub"] == "eng@acme.com"
    assert body["jti"]
    assert body["token"].count(".") == 1

    # Minted token authenticates tenant routes.
    audits = client.get(
        "/audits", headers={"Authorization": f"Bearer {body['token']}"}
    )
    assert audits.status_code == 200

    # List shows metadata only — never the token string.
    listing = client.get(
        "/admin/tokens", headers=_admin_headers(), params={"org_id": "org_acme"}
    )
    assert listing.status_code == 200
    tokens = listing.json()["tokens"]
    assert len(tokens) == 1
    assert tokens[0]["jti"] == body["jti"]
    assert tokens[0]["revoked_at_utc"] is None
    assert body["token"] not in listing.text

    # Revoke, then the same token is rejected.
    revoke = client.delete(
        f"/admin/tokens/{body['jti']}", headers=_admin_headers()
    )
    assert revoke.status_code == 200
    assert revoke.json()["status"] == "revoked"

    denied = client.get(
        "/audits", headers={"Authorization": f"Bearer {body['token']}"}
    )
    assert denied.status_code == 401
    assert denied.json()["detail"] == "Token revoked"

    # Second revoke is a 404.
    again = client.delete(f"/admin/tokens/{body['jti']}", headers=_admin_headers())
    assert again.status_code == 404


def test_unregistered_jti_token_still_works_until_expiry() -> None:
    """Tokens minted outside the admin API (no jti) cannot be revoked."""
    client = _make_client()
    token = mint_auth_token("org_acme", "user@x.com", _AUTH_SECRET)
    resp = client.get("/audits", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200


def test_revocation_is_tenant_bound() -> None:
    """A revoked jti only kills the token carrying that jti."""
    client = _make_client()
    mint = client.post(
        "/admin/tokens",
        headers=_admin_headers(),
        json={"org_id": "org_a", "sub": "a@x.com"},
    ).json()
    other = mint_auth_token("org_b", "b@x.com", _AUTH_SECRET)
    client.delete(f"/admin/tokens/{mint['jti']}", headers=_admin_headers())
    assert (
        client.get("/audits", headers={"Authorization": f"Bearer {other}"}).status_code
        == 200
    )


def test_api_token_store_roundtrip_and_revocation() -> None:
    for store in (
        InMemoryAuditStore(),
        SQLiteAuditStore(":memory:"),
    ):
        record = IssuedApiToken(
            jti="jti-1",
            org_id="org_a",
            sub="user@x.com",
            expires_at_utc=datetime.now(UTC) + timedelta(days=30),
        )
        store.save_api_token(record)
        assert store.get_api_token("jti-1") == record
        assert store.revoke_api_token("jti-1") is True
        revoked = store.get_api_token("jti-1")
        assert revoked is not None and revoked.revoked_at_utc is not None
        # Idempotent: second revoke is a no-op.
        assert store.revoke_api_token("jti-1") is False
        assert store.revoke_api_token("missing") is False
        assert store.list_api_tokens_for_org("org_a") == [revoked]
        assert store.list_api_tokens_for_org("org_b") == []
