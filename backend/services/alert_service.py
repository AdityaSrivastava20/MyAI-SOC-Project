"""Alert ingestion, AI scoring, Threat Intelligence enrichment, and alert persistence."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ai.log_anomaly.predictor import predict_log_anomaly
from ai.risk_engine.scoring import compute_risk_score
from backend.database.models import Alert
from backend.database.repositories.alert_repo import AlertRepository
from backend.services.notification_service import create_notification
from ingestion import normalize_event
from threat_intelligence.feeds.feed_manager import enrich_event_with_ti


def process_security_event(
    db: Session,
    raw_event: dict[str, Any],
    organization_id: int | None = None,
    user_id: int | None = None,
) -> Alert:
    """Run an ingested event through Anomaly AI -> Risk Engine -> TI/MITRE -> Alert DB."""
    event = normalize_event(raw_event)
    anomaly = predict_log_anomaly(event)
    ti = enrich_event_with_ti(event)

    ev_type = str(event.get("event_type", "")).lower()
    context = {
        "ti_reputation": ti["highest_reputation"],
        "privilege_escalation": ev_type == "privilege_escalation" or "attachuserpolicy" in str(event.get("message", "")).lower(),
        "successful_after_failures": ev_type == "successful_login" and int(event.get("failed_attempts", 0)) > 0,
    }
    risk = compute_risk_score(
        base_ml_score=anomaly["anomaly_score"],
        event=event,
        context=context,
        reasons=anomaly["reasons"],
    )

    title = f"{risk['category']}: {event.get('event_type')} on {event.get('hostname') or event.get('username') or event.get('source_ip') or 'asset'}"
    repo = AlertRepository(db)
    alert = repo.create(
        organization_id=organization_id,
        user_id=user_id,
        title=title[:235],
        source_type=str(event.get("source_type", "system")),
        source_ip=event.get("source_ip"),
        destination_ip=event.get("destination_ip"),
        username=event.get("username"),
        hostname=event.get("hostname"),
        event_type=str(event.get("event_type", "security_event")),
        category=risk["category"],
        severity=risk["severity"],
        risk_score=risk["risk_score"],
        risk_score_100=risk["risk_score_100"],
        confidence=risk["confidence"],
        status="OPEN",
        message=str(event.get("message", "")),
        reasons=risk["reasons"],
        mitre_attck=ti["mitre_attck"],
        threat_intel={
            "highest_reputation": ti["highest_reputation"],
            "ip_intelligence": ti["ip_intelligence"],
            "domain_intelligence": ti["domain_intelligence"],
        },
    )

    if risk["severity"] in {"HIGH", "CRITICAL"}:
        create_notification(
            db,
            title=f"{risk['severity']} Alert: {risk['category']}",
            message=alert.title,
            severity=risk["severity"],
            user_id=user_id,
            organization_id=organization_id,
        )

    return alert
