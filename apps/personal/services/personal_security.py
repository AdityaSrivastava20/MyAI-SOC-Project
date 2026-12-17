"""Personal security orchestration service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from apps.personal.services.personal_risk import compute_personal_posture


def get_personal_security_summary(db: Session, user_id: int) -> dict:
    posture = compute_personal_posture(db, user_id)
    status = "Protected" if posture["open_alerts"] == 0 else "Action Needed"
    return {**posture, "status": status}
