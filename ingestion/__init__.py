"""Multi-source security telemetry ingestion and normalization."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def normalize_event(raw: dict[str, Any], default_source: str = "generic") -> dict[str, Any]:
    """Normalize heterogeneous log payloads into the canonical AI-SOC SecurityEvent dictionary."""
    return {
        "timestamp": raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "source_type": raw.get("source_type") or default_source,
        "source_ip": raw.get("source_ip") or raw.get("src_ip"),
        "destination_ip": raw.get("destination_ip") or raw.get("dst_ip"),
        "destination_port": raw.get("destination_port") or raw.get("port"),
        "username": raw.get("username") or raw.get("user"),
        "hostname": raw.get("hostname") or raw.get("host"),
        "event_type": raw.get("event_type") or "security_event",
        "action": raw.get("action") or "OBSERVED",
        "failed_attempts": int(raw.get("failed_attempts", 0) or 0),
        "distinct_ips_24h": int(raw.get("distinct_ips_24h", 1) or 1),
        "bytes_transferred": int(raw.get("bytes_transferred", 0) or 0),
        "command": raw.get("command") or "",
        "url": raw.get("url") or "",
        "message": raw.get("message") or str(raw),
        "raw": raw,
    }
