"""Tests for email phishing detection."""

from ai.phishing_detection.predictor import predict_phishing


def test_phishing_email_detected():
    res = predict_phishing(
        subject="URGENT: Verify Your Corporate Account Immediately",
        body="Your account will be suspended within 2 hours. Verify password at http://secure-login-example.xyz/verify/account",
        sender="security@micros0ft-verify.xyz",
    )
    assert res["classification"] == "PHISHING"
    assert res["risk_score_100"] >= 65


def test_legitimate_email_detected():
    res = predict_phishing(
        subject="Weekly Engineering Standup Notes",
        body="Hi team, please review the sprint backlog before tomorrow's meeting.",
        sender="lead@acme-corp.local",
    )
    assert res["classification"] == "LEGITIMATE"
    assert res["risk_score_100"] < 40
