"""Organization multi-tenant management API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.organization_repo import OrganizationRepository
from backend.database.schemas import OrganizationCreate, OrganizationOut
from backend.services.organization_service import create_organization

router = APIRouter(prefix="/api/organizations", tags=["Organizations"])


@router.get("/", response_model=list[OrganizationOut])
def list_organizations(
    current_user: User = Depends(require_permission("org:read")),
    db: Session = Depends(get_db),
):
    repo = OrganizationRepository(db)
    if current_user.role == Role.SUPER_ADMIN.value:
        return repo.list_all()
    org = repo.get_by_id(current_user.organization_id) if current_user.organization_id else None
    return [org] if org else []


@router.post("/", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def add_organization(
    payload: OrganizationCreate,
    _: User = Depends(require_permission("org:create")),
    db: Session = Depends(get_db),
):
    try:
        return create_organization(
            db=db,
            name=payload.name,
            slug=payload.slug,
            plan_tier=payload.plan_tier,
            security_policy=payload.security_policy,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
