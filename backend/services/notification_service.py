"""Notification and real-time WebSocket broadcast service."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import WebSocket
from sqlalchemy.orm import Session

from backend.database.models import Notification
from backend.database.repositories.notification_repo import NotificationRepository


class ConnectionManager:
    """Manage active WebSocket clients for live SOC alert streaming."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for conn in self.active_connections:
            try:
                await conn.send_json(message)
            except Exception:
                dead.append(conn)
        for d in dead:
            self.disconnect(d)


ws_manager = ConnectionManager()


def create_notification(
    db: Session,
    title: str,
    message: str,
    severity: str = "INFO",
    user_id: int | None = None,
    organization_id: int | None = None,
) -> Notification:
    repo = NotificationRepository(db)
    notif = repo.create(
        title=title,
        message=message,
        severity=severity,
        user_id=user_id,
        organization_id=organization_id,
    )
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(ws_manager.broadcast({
            "type": "notification",
            "id": notif.id,
            "title": notif.title,
            "message": notif.message,
            "severity": notif.severity,
        }))
    except RuntimeError:
        pass
    return notif
