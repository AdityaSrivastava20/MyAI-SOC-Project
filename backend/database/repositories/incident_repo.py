"""Incident repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Incident


class IncidentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, incident_id: int) -> Incident | None:
        return self.db.query(Incident).filter(Incident.id == incident_id).first()

    def list_incidents(self, organization_id: int | None = None, limit: int = 50) -> list[Incident]:
        q = self.db.query(Incident)
        if organization_id is not None:
            q = q.filter(Incident.organization_id == organization_id)
        return q.order_by(Incident.id.desc()).limit(limit).all()

    def create(self, **kwargs) -> Incident:
        inc = Incident(**kwargs)
        self.db.add(inc)
        self.db.commit()
        self.db.refresh(inc)
        return inc
