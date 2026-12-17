"""Windows Security Event Log parser (4624, 4625, 4672, 4688)."""

from __future__ import annotations

from typing import Any

from ingestion import normalize_event

EVENT_ID_MAP = {
    4624: "successful_login",
    4625: "failed_login",
    4672: "privilege_escalation",
    4688: "suspicious_command",
    5156: "network_connection",
}


def parse_windows_event(record: dict[str, Any]) -> dict[str, Any]:
    """Parse a Windows Event Log JSON record."""
    event_id = int(record.get("EventID", 0) or 0)
    mapped_type = EVENT_ID_MAP.get(event_id, record.get("event_type", "windows_event"))
    return normalize_event({
        "timestamp": record.get("TimeCreated") or record.get("timestamp"),
        "source_type": "windows",
        "source_ip": record.get("IpAddress") or record.get("source_ip"),
        "hostname": record.get("Computer") or record.get("hostname"),
        "username": record.get("TargetUserName") or record.get("username"),
        "event_type": mapped_type,
        "failed_attempts": 5 if event_id == 4625 else int(record.get("failed_attempts", 0) or 0),
        "command": record.get("CommandLine") or record.get("command") or "",
        "message": record.get("Message") or f"Windows EventID {event_id}: {mapped_type}",
    })
