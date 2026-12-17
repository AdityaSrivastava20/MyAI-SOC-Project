"""Organization repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Organization


class OrganizationRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, org_id: int) -> Organization | None:
        return self.db.query(Organization).filter(Organization.id == org_id).first()

    def get_by_slug(self, slug: str) -> Organization | None:
        return self.db.query(Organization).filter(Organization.slug == slug).first()

    def list_all(self) -> list[Organization]:
        return self.db.query(Organization).order_by(Organization.id.asc()).all()

    def create(self, **kwargs) -> Organization:
        org = Organization(**kwargs)
        self.db.add(org)
        self.db.commit()
        self.db.refresh(org)
        return org
