"""Personal alerts service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.repositories.alert_repo import AlertRepository


def get_personal_alerts(db: Session, user_id: int):
    return AlertRepository(db).list_alerts(user_id=user_id)
