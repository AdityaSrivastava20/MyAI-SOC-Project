"""Personal dashboard route."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from apps.personal.services.personal_security import get_personal_security_summary
from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import User

router = APIRouter(prefix="/api/personal/dashboard", tags=["Personal App"])


@router.get("/")
def personal_dashboard(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_personal_security_summary(db, current_user.id)
