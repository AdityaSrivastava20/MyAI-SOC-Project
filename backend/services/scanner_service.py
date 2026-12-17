"""Personal & Enterprise scanner service (URL, Phishing Email, Static Malware File)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ai.malware_detection.file_analyzer import analyze_file_bytes
from ai.phishing_detection.predictor import predict_phishing
from ai.url_detection.predictor import predict_url
from backend.database.models import Alert, ScanRecord
from backend.services.notification_service import create_notification


def _record_scan_and_maybe_alert(
    db: Session,
    scan_type: str,
    target: str,
    classification: str,
    risk_score_100: int,
    risk_score: float,
    reasons: list[str],
    details: dict[str, Any],
    user_id: int | None,
    organization_id: int | None,
) -> ScanRecord:
    rec = ScanRecord(
        user_id=user_id,
        organization_id=organization_id,
        scan_type=scan_type,
        target=target[:290],
        classification=classification,
        risk_score_100=risk_score_100,
        details=details,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    if risk_score_100 >= 60:
        sev = "CRITICAL" if risk_score_100 >= 85 else "HIGH"
        cat = "Phishing" if scan_type in {"url", "phishing"} else "Malicious Network Activity"
        alert = Alert(
            organization_id=organization_id,
            user_id=user_id,
            title=f"{scan_type.upper()} Threat Detected: {target[:80]}",
            source_type=f"scanner_{scan_type}",
            event_type="phishing" if scan_type in {"url", "phishing"} else "malware_alert",
            category=cat,
            severity=sev,
            risk_score=risk_score,
            risk_score_100=risk_score_100,
            confidence=0.92,
            status="OPEN",
            message=f"Scanner classified {scan_type} '{target[:120]}' as {classification}",
            reasons=reasons,
            mitre_attck={"tactic": "Initial Access", "tactic_id": "TA0001", "technique_id": "T1566"},
            threat_intel={},
        )
        db.add(alert)
        db.commit()
        create_notification(
            db,
            title=f"{sev} {scan_type.upper()} Risk Detected",
            message=f"{target[:100]} scored {risk_score_100}/100 ({classification}).",
            severity=sev,
            user_id=user_id,
            organization_id=organization_id,
        )
    return rec


def run_url_scan(db: Session, url: str, user_id: int | None = None, organization_id: int | None = None) -> dict[str, Any]:
    result = predict_url(url)
    rec = _record_scan_and_maybe_alert(
        db=db,
        scan_type="url",
        target=url,
        classification=result["classification"],
        risk_score_100=result["risk_score_100"],
        risk_score=result["risk_score"],
        reasons=result["reasons"],
        details=result,
        user_id=user_id,
        organization_id=organization_id,
    )
    return {**result, "scan_id": rec.id}


def run_phishing_scan(
    db: Session,
    subject: str,
    body: str,
    sender: str = "",
    user_id: int | None = None,
    organization_id: int | None = None,
) -> dict[str, Any]:
    result = predict_phishing(subject=subject, body=body, sender=sender)
    rec = _record_scan_and_maybe_alert(
        db=db,
        scan_type="phishing",
        target=subject or sender or "Email Message",
        classification=result["classification"],
        risk_score_100=result["risk_score_100"],
        risk_score=result["risk_score"],
        reasons=result["reasons"],
        details=result,
        user_id=user_id,
        organization_id=organization_id,
    )
    return {**result, "scan_id": rec.id}


def run_file_scan(
    db: Session,
    filename: str,
    data: bytes,
    user_id: int | None = None,
    organization_id: int | None = None,
) -> dict[str, Any]:
    result = analyze_file_bytes(filename=filename, data=data)
    rec = _record_scan_and_maybe_alert(
        db=db,
        scan_type="file",
        target=filename,
        classification=result["classification"],
        risk_score_100=result["risk_score_100"],
        risk_score=result["risk_score"],
        reasons=result["reasons"],
        details=result,
        user_id=user_id,
        organization_id=organization_id,
    )
    return {**result, "scan_id": rec.id}
