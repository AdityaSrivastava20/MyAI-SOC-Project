"""Organization and tenant management service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Organization
from backend.database.repositories.organization_repo import OrganizationRepository


def create_organization(
    db: Session,
    name: str,
    slug: str,
    plan_tier: str = "enterprise",
    security_policy: dict | None = None,
) -> Organization:
    repo = OrganizationRepository(db)
    if repo.get_by_slug(slug) is not None:
        raise ValueError(f"Organization slug '{slug}' already exists")
    return repo.create(
        name=name,
        slug=slug,
        plan_tier=plan_tier,
        security_policy=security_policy or {"mfa_required": True, "auto_correlate": True, "max_failed_logins": 10},
    )
