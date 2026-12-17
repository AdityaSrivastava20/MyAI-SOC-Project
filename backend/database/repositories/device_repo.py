"""Device repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Device


class DeviceRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_by_org(self, organization_id: int | None = None) -> list[Device]:
        q = self.db.query(Device)
        if organization_id is not None:
            q = q.filter(Device.organization_id == organization_id)
        return q.order_by(Device.id.asc()).all()

    def create(self, **kwargs) -> Device:
        dev = Device(**kwargs)
        self.db.add(dev)
        self.db.commit()
        self.db.refresh(dev)
        return dev
