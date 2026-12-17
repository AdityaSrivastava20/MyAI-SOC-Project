"""Alert repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Alert


class AlertRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, alert_id: int) -> Alert | None:
        return self.db.query(Alert).filter(Alert.id == alert_id).first()

    def list_alerts(
        self,
        organization_id: int | None = None,
        user_id: int | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[Alert]:
        q = self.db.query(Alert)
        if organization_id is not None:
            q = q.filter(Alert.organization_id == organization_id)
        if user_id is not None:
            q = q.filter(Alert.user_id == user_id)
        if severity:
            q = q.filter(Alert.severity == severity.upper())
        return q.order_by(Alert.id.desc()).limit(limit).all()

    def create(self, **kwargs) -> Alert:
        alert = Alert(**kwargs)
        self.db.add(alert)
        self.db.commit()
        self.db.refresh(alert)
        return alert
