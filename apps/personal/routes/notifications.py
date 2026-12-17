"""Personal notifications routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.notification_repo import NotificationRepository

router = APIRouter(prefix="/api/personal/notifications", tags=["Personal App"])


@router.get("/")
def list_personal_notifications(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return NotificationRepository(db).list_for_user(user_id=current_user.id)
