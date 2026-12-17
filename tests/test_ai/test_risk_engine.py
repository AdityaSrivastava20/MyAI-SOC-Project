"""Tests for Risk Engine scoring, alert correlation, and static malware analyzer."""

from ai.alert_correlation.correlation_engine import correlate_alerts
from ai.malware_detection.file_analyzer import analyze_file_bytes
from ai.risk_engine.scoring import compute_risk_score


def test_risk_engine_escalation():
    res = compute_risk_score(
        base_ml_score=0.68,
        event={"event_type": "failed_login", "failed_attempts": 30},
        context={"ti_reputation": "malicious", "successful_after_failures": True},
    )
    assert res["severity"] == "CRITICAL"
    assert res["risk_score_100"] >= 85


def test_alert_correlation_groups_attack_chain():
    alerts = [
        {"id": 1, "source_ip": "185.220.101.45", "username": "root", "severity": "MEDIUM", "risk_score_100": 55, "category": "Port Scanning", "timestamp": "2026-12-15T10:02:00Z"},
        {"id": 2, "source_ip": "185.220.101.45", "username": "root", "severity": "HIGH", "risk_score_100": 78, "category": "Brute Force", "timestamp": "2026-12-15T10:05:00Z"},
        {"id": 3, "source_ip": "185.220.101.45", "username": "deploy", "severity": "HIGH", "risk_score_100": 82, "category": "Malicious Network Activity", "timestamp": "2026-12-15T10:11:00Z"},
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 3
    assert incidents[0]["severity"] == "CRITICAL"


def test_static_malware_eicar_detection():
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    res = analyze_file_bytes("eicar.txt", eicar)
    assert res["classification"] == "MALICIOUS"
    assert res["execution_policy"] == "STATIC_ONLY_NO_EXECUTION"
