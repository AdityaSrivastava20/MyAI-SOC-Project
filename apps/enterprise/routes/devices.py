"""Enterprise devices routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.auth.authorization import require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.device_repo import DeviceRepository

router = APIRouter(prefix="/api/enterprise/devices", tags=["Enterprise App"])


@router.get("/")
def list_enterprise_devices(
    current_user: User = Depends(require_permission("devices:read")),
    db: Session = Depends(get_db),
):
    org_id = None if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return DeviceRepository(db).list_by_org(organization_id=org_id)
