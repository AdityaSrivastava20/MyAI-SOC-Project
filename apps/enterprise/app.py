"""Standalone Enterprise SOC FastAPI application & router export."""

from __future__ import annotations

from fastapi import APIRouter, FastAPI

from apps.enterprise.config import config
from apps.enterprise.routes import alerts, dashboard, devices, incidents, organizations

router = APIRouter()
router.include_router(dashboard.router)
router.include_router(organizations.router)
router.include_router(devices.router)
router.include_router(alerts.router)
router.include_router(incidents.router)

app = FastAPI(title=config.app_name, version="1.0.0")
app.include_router(router)
