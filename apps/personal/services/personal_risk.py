"""Personal risk calculation service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import Alert, ScanRecord


def compute_personal_posture(db: Session, user_id: int) -> dict:
    scans = db.query(ScanRecord).filter(ScanRecord.user_id == user_id).all()
    alerts = db.query(Alert).filter(Alert.user_id == user_id, Alert.status == "OPEN").all()
    avg_risk = int(sum(s.risk_score_100 for s in scans) / len(scans)) if scans else 5
    return {
        "overall_risk_score": min(100, avg_risk + len(alerts) * 10),
        "open_alerts": len(alerts),
        "total_scans": len(scans),
    }
