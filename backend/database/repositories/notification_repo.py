"""Notification repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Notification


class NotificationRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_for_user(self, user_id: int | None = None, organization_id: int | None = None, limit: int = 50) -> list[Notification]:
        q = self.db.query(Notification)
        if user_id is not None:
            q = q.filter(Notification.user_id == user_id)
        elif organization_id is not None:
            q = q.filter(Notification.organization_id == organization_id)
        return q.order_by(Notification.id.desc()).limit(limit).all()

    def create(self, **kwargs) -> Notification:
        notif = Notification(**kwargs)
        self.db.add(notif)
        self.db.commit()
        self.db.refresh(notif)
        return notif
