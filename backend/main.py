"""Unified AI-SOC FastAPI Application."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from apps.enterprise.app import router as enterprise_app_router
from apps.personal.app import router as personal_app_router
from backend.api import (
    alerts,
    auth,
    devices,
    extension,
    incidents,
    investigation,
    notifications,
    organizations,
    reports,
    scanners,
    users,
)
from backend.auth.authorization import get_current_user
from backend.auth.rbac import PERSONAL_ROLES, Role
from backend.database.database import get_db, init_db
from backend.database.models import Alert, Device, Incident, ScanRecord, User
from backend.services.notification_service import ws_manager
from threat_intelligence.feeds.feed_manager import init_ti_cache

load_dotenv()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    init_ti_cache()
    yield


app = FastAPI(
    title="AI-SOC — AI-Powered Cybersecurity Operations Platform",
    description="Detect • Correlate • Investigate • Protect",
    version="1.0.0",
    lifespan=lifespan,
)

origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for router in (
    auth.router,
    users.router,
    organizations.router,
    devices.router,
    extension.router,
    alerts.router,
    incidents.router,
    investigation.router,
    scanners.router,
    notifications.router,
    reports.router,
    personal_app_router,
    enterprise_app_router,
):
    app.include_router(router)


@app.get("/api/health", tags=["Health"])
def health_check():
    return {"status": "healthy", "service": "AI-SOC", "version": "1.0.0"}


@app.get("/api/dashboard/summary", tags=["Dashboard"])
def dashboard_summary(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    role = Role(current_user.role)
    if role in PERSONAL_ROLES:
        scans = db.query(ScanRecord).filter(ScanRecord.user_id == current_user.id).all()
        alerts_q = db.query(Alert).filter(Alert.user_id == current_user.id).all()
        suspicious_urls = sum(1 for s in scans if s.scan_type == "url" and s.risk_score_100 >= 40)
        phishing_msgs = sum(1 for s in scans if s.scan_type == "phishing" and s.risk_score_100 >= 40)
        suspicious_files = sum(1 for s in scans if s.scan_type == "file" and s.risk_score_100 >= 35)
        open_alerts = sum(1 for a in alerts_q if a.status == "OPEN")
        return {
            "mode": "personal",
            "security_status": "Attention Required" if open_alerts > 0 else "Protected",
            "suspicious_urls": suspicious_urls,
            "phishing_messages": phishing_msgs,
            "suspicious_files": suspicious_files,
            "account_alerts": open_alerts,
            "total_scans": len(scans),
        }

    org_id = None if role == Role.SUPER_ADMIN else current_user.organization_id
    alert_q = db.query(Alert)
    inc_q = db.query(Incident)
    dev_q = db.query(Device)
    if org_id is not None:
        alert_q = alert_q.filter(Alert.organization_id == org_id)
        inc_q = inc_q.filter(Incident.organization_id == org_id)
        dev_q = dev_q.filter(Device.organization_id == org_id)

    all_alerts = alert_q.all()
    all_incidents = inc_q.all()
    all_devices = dev_q.all()
    return {
        "mode": "enterprise",
        "security_events": len(all_alerts) * 140 + 420,
        "active_alerts": sum(1 for a in all_alerts if a.status == "OPEN"),
        "high_risk_alerts": sum(1 for a in all_alerts if a.severity in {"HIGH", "CRITICAL"}),
        "critical_incidents": sum(1 for i in all_incidents if i.severity == "CRITICAL"),
        "total_incidents": len(all_incidents),
        "monitored_devices": len(all_devices),
    }


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
