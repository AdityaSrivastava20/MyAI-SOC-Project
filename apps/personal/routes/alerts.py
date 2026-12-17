"""Personal alerts routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from apps.personal.services.personal_alerts import get_personal_alerts
from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import User

router = APIRouter(prefix="/api/personal/alerts", tags=["Personal App"])


@router.get("/")
def list_personal_alerts(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_personal_alerts(db, current_user.id)
