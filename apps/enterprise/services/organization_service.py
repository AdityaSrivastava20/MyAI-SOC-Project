"""Enterprise organization service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.repositories.organization_repo import OrganizationRepository


def get_enterprise_org_summary(db: Session, organization_id: int | None):
    repo = OrganizationRepository(db)
    if organization_id is None:
        return repo.list_all()
    org = repo.get_by_id(organization_id)
    return [org] if org else []
