"""Tests for log anomaly detection."""

from ai.log_anomaly.predictor import predict_log_anomaly


def test_anomalous_brute_force_log():
    res = predict_log_anomaly({
        "source_type": "linux_auth",
        "event_type": "failed_login",
        "failed_attempts": 37,
        "distinct_ips_24h": 6,
        "bytes_transferred": 200000,
        "destination_port": 22,
        "hour_of_day": 2,
    })
    assert res["is_anomaly"] is True
    assert res["anomaly_score_100"] >= 55


def test_normal_login_log():
    res = predict_log_anomaly({
        "source_type": "application",
        "event_type": "successful_login",
        "failed_attempts": 0,
        "distinct_ips_24h": 1,
        "bytes_transferred": 4200,
        "destination_port": 443,
        "hour_of_day": 11,
    })
    assert res["is_anomaly"] is False
    assert res["anomaly_score_100"] < 55
