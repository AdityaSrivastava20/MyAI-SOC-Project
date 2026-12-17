"""Standalone Personal Security FastAPI application & router export."""

from __future__ import annotations

from fastapi import APIRouter, FastAPI

from apps.personal.config import config
from apps.personal.routes import alerts, dashboard, notifications, scanner

router = APIRouter()
router.include_router(dashboard.router)
router.include_router(scanner.router)
router.include_router(alerts.router)
router.include_router(notifications.router)

app = FastAPI(title=config.app_name, version="1.0.0")
app.include_router(router)
