"""Tests for URL detection features and predictor."""

from ai.url_detection.predictor import predict_url


def test_malicious_url_detected():
    res = predict_url("http://secure-login-example.xyz/verify/account")
    assert res["classification"] in {"MALICIOUS", "SUSPICIOUS"}
    assert res["risk_score_100"] >= 65
    assert len(res["reasons"]) >= 1


def test_safe_url_detected():
    res = predict_url("https://docs.python.org/3/library/hashlib.html")
    assert res["classification"] == "SAFE"
    assert res["risk_score_100"] < 40
