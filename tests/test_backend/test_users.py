"""Tests for RBAC and multi-tenant isolation."""


def _login_headers(client, email: str, password: str = "Pass1234!") -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_personal_user_denied_enterprise_users_endpoint(client, seeded_users):
    headers = _login_headers(client, "user@personal.local")
    resp = client.get("/api/users/", headers=headers)
    assert resp.status_code == 403


def test_tenant_isolation_enforced(client, seeded_users):
    headers = _login_headers(client, "analyst@acme.local")
    nova_id = seeded_users["nova"].id
    resp = client.get(f"/api/alerts/?organization_id={nova_id}", headers=headers)
    assert resp.status_code == 403
