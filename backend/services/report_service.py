"""Incident report retrieval and export service."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.database.repositories.incident_repo import IncidentRepository
from backend.services.incident_service import run_incident_investigation


def list_incident_reports(db: Session, organization_id: int | None = None) -> list[dict[str, Any]]:
    incidents = IncidentRepository(db).list_incidents(organization_id=organization_id)
    reports = []
    for inc in incidents:
        reports.append({
            "incident_id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "risk_score_100": inc.risk_score_100,
            "executive_summary": inc.investigation_summary,
            "markdown_report": inc.markdown_report,
            "created_at": inc.created_at.isoformat() if inc.created_at else "",
        })
    return reports


def generate_report_for_incident(db: Session, incident_id: int) -> dict[str, Any] | None:
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        return None
    inv = run_incident_investigation(db, inc)
    return inv["report"]
