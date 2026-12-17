"""Role-aware Chrome Extension API endpoints for Website, File/Download, and Gmail inspection."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ai.malware_detection.file_analyzer import HIGH_RISK_EXTENSIONS
from ai.url_detection.predictor import predict_url
from backend.auth.authorization import get_current_user, require_permission
from backend.auth.rbac import SOC_ANALYST_ROLES, Role
from backend.database.database import get_db
from backend.database.models import ScanRecord, User
from backend.database.schemas import PhishingScanRequest, URLScanRequest
from backend.services.alert_service import process_security_event
from backend.services.incident_service import correlate_open_alerts_into_incidents
from backend.services.scanner_service import run_file_scan, run_phishing_scan, run_url_scan
from threat_intelligence.enrichment.whois_lookup import lookup_whois
from threat_intelligence.feeds.feed_manager import enrich_event_with_ti
from threat_intelligence.ioc.domain_analyzer import analyze_domain
from threat_intelligence.ioc.ioc_extractor import extract_iocs

router = APIRouter(prefix="/api/extension", tags=["Chrome Extension"])

MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def _is_enterprise(user: User) -> bool:
    try:
        return Role(user.role) in SOC_ANALYST_ROLES
    except ValueError:
        return False


class DownloadInspectRequest(BaseModel):
    filename: str
    url: str = ""
    mime_type: str = ""
    file_size: int = 0


class EscalateRequest(BaseModel):
    target_type: str
    target: str
    severity: str = "HIGH"
    summary: str = ""
    source_ip: str | None = None


@router.post("/inspect-url")
def inspect_url(
    payload: URLScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    res = run_url_scan(
        db=db,
        url=payload.url,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if not _is_enterprise(current_user):
        return {
            "detail_mode": "normal",
            "target_type": "website",
            "target": res["url"],
            "classification": res["classification"],
            "risk_score_100": res["risk_score_100"],
            "summary": f"Website classified as {res['classification']} ({res['risk_score_100']}/100).",
            "advisory": res["advisory"],
            "scan_id": res["scan_id"],
        }

    parsed = urlparse(res["normalized_url"])
    domain = (parsed.hostname or "").lower()
    ti_domain = {**analyze_domain(domain), "whois": lookup_whois(domain)} if domain else {}
    ti_event = enrich_event_with_ti({
        "event_type": "phishing" if res["risk_score_100"] >= 40 else "http_request",
        "url": res["url"],
        "message": f"Browser navigation to {res['url']}",
    })
    return {
        "detail_mode": "enterprise",
        "target_type": "website",
        "target": res["url"],
        "normalized_url": res["normalized_url"],
        "classification": res["classification"],
        "risk_score_100": res["risk_score_100"],
        "confidence_pct": res["confidence_pct"],
        "advisory": res["advisory"],
        "reasons": res["reasons"],
        "features": res["features"],
        "threat_intel": {
            "domain_info": ti_domain,
            "highest_reputation": ti_event["highest_reputation"],
            "ip_intelligence": ti_event["ip_intelligence"],
        },
        "mitre_attck": ti_event["mitre_attck"],
        "extracted_iocs": ti_event["iocs"],
        "organization_id": current_user.organization_id,
        "scan_id": res["scan_id"],
    }


@router.post("/inspect-gmail")
def inspect_gmail(
    payload: PhishingScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    res = run_phishing_scan(
        db=db,
        subject=payload.subject,
        body=payload.body,
        sender=payload.sender,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if not _is_enterprise(current_user):
        advisory = (
            "Suspicious phishing indicators found. Do not click links or share credentials."
            if res["classification"] != "LEGITIMATE"
            else "No obvious phishing indicators detected in this email."
        )
        return {
            "detail_mode": "normal",
            "target_type": "gmail",
            "target": res["subject"] or res["sender"] or "Gmail Message",
            "sender": res["sender"],
            "subject": res["subject"],
            "classification": res["classification"],
            "risk_score_100": res["risk_score_100"],
            "summary": f"Email classified as {res['classification']} ({res['risk_score_100']}/100).",
            "advisory": advisory,
            "scan_id": res["scan_id"],
        }

    combined = f"{payload.sender} {payload.subject} {payload.body}"
    iocs = extract_iocs(combined)
    ti_event = enrich_event_with_ti({
        "event_type": "phishing",
        "message": combined[:1000],
    })
    domain_enrichments = [{**analyze_domain(d), "whois": lookup_whois(d)} for d in iocs["domains"][:5]]
    return {
        "detail_mode": "enterprise",
        "target_type": "gmail",
        "target": res["subject"] or res["sender"] or "Gmail Message",
        "sender": res["sender"],
        "subject": res["subject"],
        "classification": res["classification"],
        "risk_score_100": res["risk_score_100"],
        "phishing_probability": res["phishing_probability"],
        "reasons": res["reasons"],
        "extracted_urls": res["extracted_urls"],
        "url_assessments": res["url_assessments"],
        "extracted_iocs": iocs,
        "threat_intel": {
            "domains": domain_enrichments,
            "highest_reputation": ti_event["highest_reputation"],
        },
        "mitre_attck": ti_event["mitre_attck"],
        "organization_id": current_user.organization_id,
        "scan_id": res["scan_id"],
    }


@router.post("/inspect-file")
async def inspect_file_upload(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    data = await file.read()
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds 5MB limit")
    res = run_file_scan(
        db=db,
        filename=file.filename or "uploaded_file.bin",
        data=data,
        user_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if not _is_enterprise(current_user):
        advisory = (
            "Potentially dangerous file detected. Do not open or execute this file."
            if res["classification"] != "CLEAN"
            else "Static scan found no known malware signatures."
        )
        return {
            "detail_mode": "normal",
            "target_type": "file",
            "target": res["filename"],
            "classification": res["classification"],
            "risk_score_100": res["risk_score_100"],
            "summary": f"File '{res['filename']}' classified as {res['classification']} ({res['risk_score_100']}/100).",
            "advisory": advisory,
            "scan_id": res["scan_id"],
        }

    ti_event = enrich_event_with_ti({
        "event_type": "suspicious_command" if res["classification"] != "CLEAN" else "file_access",
        "message": f"Static file inspection for {res['filename']} sha256={res['hashes']['sha256']}",
    })
    return {
        "detail_mode": "enterprise",
        "target_type": "file",
        "target": res["filename"],
        "classification": res["classification"],
        "risk_score_100": res["risk_score_100"],
        "size_bytes": res["size_bytes"],
        "extension": res["extension"],
        "detected_type": res["detected_type"],
        "entropy": res["entropy"],
        "hashes": res["hashes"],
        "hash_reputation": res["hash_reputation"],
        "yara_matches": res["yara_matches"],
        "reasons": res["reasons"],
        "execution_policy": res["execution_policy"],
        "mitre_attck": ti_event["mitre_attck"],
        "organization_id": current_user.organization_id,
        "scan_id": res["scan_id"],
    }


@router.post("/inspect-download")
def inspect_download_metadata(
    payload: DownloadInspectRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ext = Path(payload.filename).suffix.lower()
    url_eval = predict_url(payload.url) if payload.url else {"risk_score_100": 0, "reasons": [], "classification": "SAFE"}

    score_100 = int(url_eval["risk_score_100"])
    reasons: list[str] = list(url_eval.get("reasons", []))
    if ext in HIGH_RISK_EXTENSIONS:
        score_100 = min(100, max(score_100 + 35, 65))
        reasons.append(f"High-risk executable or macro-enabled file extension ({ext})")
    if "executable" in payload.mime_type.lower() or "msdownload" in payload.mime_type.lower():
        score_100 = min(100, score_100 + 25)
        reasons.append(f"Executable MIME type detected ({payload.mime_type})")

    classification = "MALICIOUS" if score_100 >= 70 else ("SUSPICIOUS" if score_100 >= 38 else "CLEAN")
    rec = ScanRecord(
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        scan_type="file",
        target=payload.filename[:290],
        classification=classification,
        risk_score_100=score_100,
        details={"url": payload.url, "mime_type": payload.mime_type, "reasons": reasons},
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    if not _is_enterprise(current_user):
        return {
            "detail_mode": "normal",
            "target_type": "file",
            "target": payload.filename,
            "classification": classification,
            "risk_score_100": score_100,
            "summary": f"Download '{payload.filename}' classified as {classification} ({score_100}/100).",
            "advisory": "Verify file source before opening." if classification != "CLEAN" else "Download appears safe.",
            "scan_id": rec.id,
        }

    ti_event = enrich_event_with_ti({
        "event_type": "suspicious_command" if classification != "CLEAN" else "file_access",
        "url": payload.url,
        "message": f"File download {payload.filename} from {payload.url}",
    })
    return {
        "detail_mode": "enterprise",
        "target_type": "file",
        "target": payload.filename,
        "download_url": payload.url,
        "extension": ext,
        "mime_type": payload.mime_type or "unknown",
        "file_size": payload.file_size,
        "classification": classification,
        "risk_score_100": score_100,
        "reasons": reasons or ["Standard archive/document download metadata"],
        "threat_intel": {
            "highest_reputation": ti_event["highest_reputation"],
            "domain_intelligence": ti_event["domain_intelligence"],
        },
        "mitre_attck": ti_event["mitre_attck"],
        "organization_id": current_user.organization_id,
        "scan_id": rec.id,
    }


@router.post("/escalate")
def escalate_to_soc(
    payload: EscalateRequest,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    alert = process_security_event(
        db=db,
        raw_event={
            "source_type": f"extension_{payload.target_type}",
            "source_ip": payload.source_ip,
            "event_type": "phishing" if payload.target_type in {"website", "gmail"} else "suspicious_command",
            "failed_attempts": 12 if payload.severity in {"HIGH", "CRITICAL"} else 2,
            "message": f"[Chrome Extension Escalation] {payload.target_type.upper()}: {payload.target} — {payload.summary}",
        },
        organization_id=current_user.organization_id,
        user_id=current_user.id,
    )
    incidents = correlate_open_alerts_into_incidents(db=db, organization_id=current_user.organization_id)
    return {
        "alert_id": alert.id,
        "severity": alert.severity,
        "correlated_incidents": [i.incident_code for i in incidents],
    }
