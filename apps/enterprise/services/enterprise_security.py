"""Enterprise security posture service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.repositories.alert_repo import AlertRepository
from backend.database.repositories.device_repo import DeviceRepository
from backend.database.repositories.incident_repo import IncidentRepository


def get_enterprise_posture(db: Session, organization_id: int | None) -> dict:
    alerts = AlertRepository(db).list_alerts(organization_id=organization_id, limit=500)
    incidents = IncidentRepository(db).list_incidents(organization_id=organization_id, limit=200)
    devices = DeviceRepository(db).list_by_org(organization_id=organization_id)
    return {
        "active_alerts": sum(1 for a in alerts if a.status == "OPEN"),
        "high_risk_alerts": sum(1 for a in alerts if a.severity in {"HIGH", "CRITICAL"}),
        "critical_incidents": sum(1 for i in incidents if i.severity == "CRITICAL"),
        "monitored_devices": len(devices),
    }
