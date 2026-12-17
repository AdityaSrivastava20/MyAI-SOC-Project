"""Enterprise organization routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from apps.enterprise.services.organization_service import get_enterprise_org_summary
from backend.auth.authorization import require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User

router = APIRouter(prefix="/api/enterprise/organizations", tags=["Enterprise App"])


@router.get("/")
def list_enterprise_orgs(
    current_user: User = Depends(require_permission("org:read")),
    db: Session = Depends(get_db),
):
    org_id = None if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return get_enterprise_org_summary(db, org_id)
