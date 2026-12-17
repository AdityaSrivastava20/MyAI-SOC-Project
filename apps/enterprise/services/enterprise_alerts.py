"""Enterprise alerts service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.repositories.alert_repo import AlertRepository


def get_enterprise_alerts(db: Session, organization_id: int | None):
    return AlertRepository(db).list_alerts(organization_id=organization_id)
