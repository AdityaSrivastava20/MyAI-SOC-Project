"""URL, Phishing Email, and Static File Scanner API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import ScanRecord, User
from backend.database.schemas import PhishingScanRequest, URLScanRequest
from backend.services.scanner_service import run_file_scan, run_phishing_scan, run_url_scan

router = APIRouter(prefix="/api/scanners", tags=["Security Scanners"])

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB safety cap


@router.post("/url")
def scan_url(
    payload: URLScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return run_url_scan(
        db=db,
        url=payload.url,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.post("/phishing")
def scan_phishing(
    payload: PhishingScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return run_phishing_scan(
        db=db,
        subject=payload.subject,
        body=payload.body,
        sender=payload.sender,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.post("/file")
async def scan_file(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    data = await file.read()
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds 5MB limit")
    return run_file_scan(
        db=db,
        filename=file.filename or "uploaded_file.bin",
        data=data,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.get("/history")
def scan_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    records = (
        db.query(ScanRecord)
        .filter(ScanRecord.user_id == current_user.id)
        .order_by(ScanRecord.id.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": r.id,
            "scan_type": r.scan_type,
            "target": r.target,
            "classification": r.classification,
            "risk_score_100": r.risk_score_100,
            "reasons": r.details.get("reasons", []),
            "created_at": r.created_at.isoformat() if r.created_at else "",
        }
        for r in records
    ]
