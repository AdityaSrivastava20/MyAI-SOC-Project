"""Tests for authentication, JWT tokens, and registration."""


def test_register_and_login(client):
    reg = client.post(
        "/api/auth/register",
        json={"email": "newuser@example.com", "full_name": "New User", "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    data = reg.json()
    assert data["user"]["role"] == "INDIVIDUAL_USER"
    token = data["access_token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "newuser@example.com"


def test_login_invalid_password(client, seeded_users):
    resp = client.post("/api/auth/login", json={"email": "analyst@acme.local", "password": "WrongPassword"})
    assert resp.status_code == 401
