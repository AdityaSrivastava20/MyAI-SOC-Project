"""Incident correlation and AI investigation orchestration service."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ai.alert_correlation.correlation_engine import correlate_alerts
from backend.database.models import Alert, Incident
from backend.database.repositories.alert_repo import AlertRepository
from backend.database.repositories.incident_repo import IncidentRepository
from investigation.investigator import investigate_incident


def _alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "timestamp": a.created_at.isoformat() if a.created_at else "",
        "source_type": a.source_type,
        "source_ip": a.source_ip,
        "destination_ip": a.destination_ip,
        "username": a.username,
        "hostname": a.hostname,
        "event_type": a.event_type,
        "category": a.category,
        "severity": a.severity,
        "risk_score_100": a.risk_score_100,
        "message": a.message,
        "title": a.title,
    }


def correlate_open_alerts_into_incidents(db: Session, organization_id: int | None = None) -> list[Incident]:
    """Correlate uncorrelated MEDIUM/HIGH/CRITICAL alerts into Incident records."""
    alert_repo = AlertRepository(db)
    inc_repo = IncidentRepository(db)

    candidates = [
        a for a in alert_repo.list_alerts(organization_id=organization_id, limit=200)
        if a.incident_id is None and a.severity in {"MEDIUM", "HIGH", "CRITICAL"}
    ]
    if not candidates:
        return []

    payloads = [_alert_to_dict(a) for a in candidates]
    groups = correlate_alerts(payloads)

    existing_count = db.query(Incident).count()
    created: list[Incident] = []
    alert_by_id = {a.id: a for a in candidates}

    for idx, grp in enumerate(groups, start=1):
        code = f"INCIDENT-{1020 + existing_count + idx}"
        inv = investigate_incident(
            incident_code=code,
            title=grp["title"],
            severity=grp["severity"],
            alerts=grp["alerts"],
        )
        inc = inc_repo.create(
            organization_id=organization_id,
            incident_code=code,
            title=grp["title"][:235],
            severity=grp["severity"],
            status="OPEN",
            risk_score_100=grp["risk_score_100"],
            assigned_to="SOC Triage Queue",
            source_ips=grp["source_ips"],
            affected_users=grp["affected_users"],
            categories=grp["categories"],
            timeline=inv["timeline"],
            investigation_summary=inv["executive_summary"],
            markdown_report=inv["report"]["markdown_report"],
        )
        for member in grp["alerts"]:
            a_obj = alert_by_id.get(member["id"])
            if a_obj:
                a_obj.incident_id = inc.id
        db.commit()
        created.append(inc)

    return created


def run_incident_investigation(db: Session, incident: Incident, question: str = "") -> dict[str, Any]:
    """Run (or re-run) AI+RAG investigation on an incident and persist summary/report."""
    alerts = [_alert_to_dict(a) for a in incident.alerts]
    if not alerts:
        alerts = [{
            "id": 0,
            "timestamp": incident.created_at.isoformat() if incident.created_at else "",
            "source_ip": incident.source_ips[0] if incident.source_ips else None,
            "username": incident.affected_users[0] if incident.affected_users else None,
            "event_type": "security_event",
            "category": incident.categories[0] if incident.categories else "Security Incident",
            "severity": incident.severity,
            "message": incident.title,
        }]

    result = investigate_incident(
        incident_code=incident.incident_code,
        title=incident.title,
        severity=incident.severity,
        alerts=alerts,
        analyst_question=question,
    )
    incident.timeline = result["timeline"]
    incident.investigation_summary = result["executive_summary"]
    incident.markdown_report = result["report"]["markdown_report"]
    db.commit()
    db.refresh(incident)
    return result
