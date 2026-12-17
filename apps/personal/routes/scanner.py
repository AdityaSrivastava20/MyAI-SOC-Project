"""Personal scanner routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import User
from backend.database.schemas import URLScanRequest
from backend.services.scanner_service import run_url_scan

router = APIRouter(prefix="/api/personal/scanner", tags=["Personal App"])


@router.post("/url")
def personal_url_scan(payload: URLScanRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return run_url_scan(db, payload.url, user_id=current_user.id, organization_id=current_user.organization_id)
