"""Incident correlation and lifecycle management API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.incident_repo import IncidentRepository
from backend.database.schemas import IncidentOut, IncidentStatusUpdate
from backend.services.incident_service import correlate_open_alerts_into_incidents

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.get("/", response_model=list[IncidentOut])
def list_incidents(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    org_scope = enforce_tenant_access(current_user, organization_id)
    return IncidentRepository(db).list_incidents(organization_id=org_scope)


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: int,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    enforce_tenant_access(current_user, inc.organization_id)
    return inc


@router.post("/correlate", response_model=list[IncidentOut])
def correlate_alerts_endpoint(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("incidents:manage")),
    db: Session = Depends(get_db),
):
    org_scope = organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return correlate_open_alerts_into_incidents(db=db, organization_id=org_scope)


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int,
    payload: IncidentStatusUpdate,
    current_user: User = Depends(require_permission("incidents:manage")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    enforce_tenant_access(current_user, inc.organization_id)
    inc.status = payload.status.upper()
    if payload.assigned_to is not None:
        inc.assigned_to = payload.assigned_to
    db.commit()
    db.refresh(inc)
    return inc
