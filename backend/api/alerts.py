"""Security alerts and log ingestion API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, get_current_user, require_permission
from backend.auth.rbac import PERSONAL_ROLES, Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.alert_repo import AlertRepository
from backend.database.schemas import AlertOut, AlertStatusUpdate, IngestEventRequest
from backend.services.alert_service import process_security_event

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("/", response_model=list[AlertOut])
def list_alerts(
    severity: str | None = None,
    organization_id: int | None = None,
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo = AlertRepository(db)
    if Role(current_user.role) in PERSONAL_ROLES:
        return repo.list_alerts(user_id=current_user.id, severity=severity, limit=limit)
    org_scope = enforce_tenant_access(current_user, organization_id)
    return repo.list_alerts(organization_id=org_scope, severity=severity, limit=limit)


@router.post("/ingest", response_model=AlertOut, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: IngestEventRequest,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return process_security_event(
        db=db,
        raw_event=payload.model_dump(),
        organization_id=org_id,
        user_id=current_user.id,
    )


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    repo = AlertRepository(db)
    alert = repo.get_by_id(alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    enforce_tenant_access(current_user, alert.organization_id)
    alert.status = payload.status.upper()
    db.commit()
    db.refresh(alert)
    return alert
