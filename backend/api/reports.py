"""Incident reports API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.incident_repo import IncidentRepository
from backend.services.report_service import generate_report_for_incident, list_incident_reports

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/")
def get_reports(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
):
    org_scope = enforce_tenant_access(current_user, organization_id)
    return list_incident_reports(db=db, organization_id=org_scope)


@router.post("/{incident_id}/generate")
def regenerate_report(
    incident_id: int,
    current_user: User = Depends(require_permission("reports:generate")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    enforce_tenant_access(current_user, inc.organization_id)
    return generate_report_for_incident(db=db, incident_id=incident_id)
