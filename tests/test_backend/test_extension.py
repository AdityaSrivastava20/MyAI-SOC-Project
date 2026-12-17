"""Tests for role-aware Chrome Extension endpoints (normal vs enterprise detail modes)."""


def _login_headers(client, email: str, password: str = "Pass1234!") -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_normal_user_gets_normal_details_for_website_gmail_file(client, seeded_users):
    headers = _login_headers(client, "user@personal.local")

    web = client.post("/api/extension/inspect-url", headers=headers, json={"url": "http://secure-login-example.xyz/verify/account"})
    assert web.status_code == 200
    web_data = web.json()
    assert web_data["detail_mode"] == "normal"
    assert "mitre_attck" not in web_data
    assert "threat_intel" not in web_data
    assert "advisory" in web_data

    gmail = client.post(
        "/api/extension/inspect-gmail",
        headers=headers,
        json={
            "sender": "security@micros0ft-verify.xyz",
            "subject": "URGENT: Verify Your Account",
            "body": "Click http://secure-login-example.xyz/verify/account immediately.",
        },
    )
    assert gmail.status_code == 200
    gmail_data = gmail.json()
    assert gmail_data["detail_mode"] == "normal"
    assert "mitre_attck" not in gmail_data

    file_res = client.post(
        "/api/extension/inspect-file",
        headers=headers,
        files={"file": ("dropper.ps1", b"powershell Invoke-WebRequest Invoke-Expression", "text/plain")},
    )
    assert file_res.status_code == 200
    file_data = file_res.json()
    assert file_data["detail_mode"] == "normal"
    assert "hashes" not in file_data


def test_enterprise_user_gets_detailed_popup_payload_and_escalation(client, seeded_users):
    headers = _login_headers(client, "analyst@acme.local")

    web = client.post("/api/extension/inspect-url", headers=headers, json={"url": "http://secure-login-example.xyz/verify/account"})
    assert web.status_code == 200
    web_data = web.json()
    assert web_data["detail_mode"] == "enterprise"
    assert "mitre_attck" in web_data
    assert "threat_intel" in web_data
    assert "features" in web_data

    gmail = client.post(
        "/api/extension/inspect-gmail",
        headers=headers,
        json={
            "sender": "security@micros0ft-verify.xyz",
            "subject": "URGENT: Verify Account",
            "body": "Click http://secure-login-example.xyz/verify/account now.",
        },
    )
    assert gmail.status_code == 200
    gmail_data = gmail.json()
    assert gmail_data["detail_mode"] == "enterprise"
    assert gmail_data["mitre_attck"]["technique_id"] == "T1566"
    assert len(gmail_data["extracted_urls"]) >= 1

    dl = client.post(
        "/api/extension/inspect-download",
        headers=headers,
        json={"filename": "invoice_payload.ps1", "url": "http://malicious-c2.xyz/invoice_payload.ps1", "mime_type": "application/x-msdownload"},
    )
    assert dl.status_code == 200
    dl_data = dl.json()
    assert dl_data["detail_mode"] == "enterprise"
    assert dl_data["classification"] == "MALICIOUS"

    esc = client.post(
        "/api/extension/escalate",
        headers=headers,
        json={"target_type": "gmail", "target": "URGENT: Verify Account", "severity": "HIGH", "summary": "Phishing link detected"},
    )
    assert esc.status_code == 200
    assert esc.json()["alert_id"] > 0
