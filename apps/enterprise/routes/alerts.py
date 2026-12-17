"""Enterprise alerts routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from apps.enterprise.services.enterprise_alerts import get_enterprise_alerts
from backend.auth.authorization import require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User

router = APIRouter(prefix="/api/enterprise/alerts", tags=["Enterprise App"])


@router.get("/")
def list_enterprise_alerts(
    current_user: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
):
    org_id = None if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return get_enterprise_alerts(db, org_id)
