"""Tests for security event ingestion, alert creation, and personal scanners."""


def _login_headers(client, email: str, password: str = "Pass1234!") -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_ingest_event_creates_enriched_alert(client, seeded_users):
    headers = _login_headers(client, "analyst@acme.local")
    resp = client.post(
        "/api/alerts/ingest",
        headers=headers,
        json={
            "source_type": "linux_auth",
            "source_ip": "185.220.101.45",
            "destination_port": 22,
            "username": "root",
            "hostname": "prod-auth-01",
            "event_type": "failed_login",
            "failed_attempts": 35,
            "distinct_ips_24h": 5,
            "message": "Failed password for root from 185.220.101.45",
        },
    )
    assert resp.status_code == 201
    alert = resp.json()
    assert alert["severity"] in {"HIGH", "CRITICAL"}
    assert alert["mitre_attck"]["technique_id"] == "T1110"


def test_personal_url_and_file_scanners(client, seeded_users):
    headers = _login_headers(client, "user@personal.local")
    url_resp = client.post("/api/scanners/url", headers=headers, json={"url": "http://secure-login-example.xyz/verify/account"})
    assert url_resp.status_code == 200
    assert url_resp.json()["classification"] in {"MALICIOUS", "SUSPICIOUS"}

    file_resp = client.post(
        "/api/scanners/file",
        headers=headers,
        files={"file": ("payload.ps1", b"powershell -EncodedCommand Invoke-WebRequest Invoke-Expression", "text/plain")},
    )
    assert file_resp.status_code == 200
    assert file_resp.json()["risk_score_100"] >= 35
