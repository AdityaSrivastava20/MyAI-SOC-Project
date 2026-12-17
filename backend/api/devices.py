"""Monitored device management API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.device_repo import DeviceRepository
from backend.database.schemas import DeviceCreate, DeviceOut

router = APIRouter(prefix="/api/devices", tags=["Devices"])


@router.get("/", response_model=list[DeviceOut])
def list_devices(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("devices:read")),
    db: Session = Depends(get_db),
):
    org_scope = enforce_tenant_access(current_user, organization_id)
    return DeviceRepository(db).list_by_org(organization_id=org_scope)


@router.post("/", response_model=DeviceOut, status_code=status.HTTP_201_CREATED)
def register_device(
    payload: DeviceCreate,
    current_user: User = Depends(require_permission("devices:manage")),
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    if org_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="organization_id is required")
    return DeviceRepository(db).create(
        organization_id=org_id,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        os_type=payload.os_type,
        status=payload.status,
        risk_score=payload.risk_score,
    )
