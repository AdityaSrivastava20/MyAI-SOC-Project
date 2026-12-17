"""User management API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.user_repo import UserRepository
from backend.database.schemas import UserCreate, UserOut
from backend.services.user_service import register_user

router = APIRouter(prefix="/api/users", tags=["Users"])


@router.get("/", response_model=list[UserOut])
def list_users(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
):
    org_scope = enforce_tenant_access(current_user, organization_id)
    return UserRepository(db).list_by_org(organization_id=org_scope)


@router.post("/", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    current_user: User = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    if payload.role == Role.SUPER_ADMIN.value and current_user.role != Role.SUPER_ADMIN.value:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SUPER_ADMIN can create SUPER_ADMIN")
    try:
        return register_user(
            db=db,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role=payload.role,
            organization_id=org_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
