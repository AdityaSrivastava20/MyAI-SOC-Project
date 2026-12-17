"""Feature extraction and normalization for security log anomaly detection."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pandas as pd

ANOMALY_FEATURE_ORDER = [
    "failed_attempts",
    "distinct_ips_24h",
    "bytes_transferred_log",
    "is_privileged_port",
    "is_off_hours",
    "is_suspicious_event_type",
]

SUSPICIOUS_EVENT_TYPES = {
    "failed_login", "port_scan", "suspicious_command", "dos_activity",
    "credential_attack", "privilege_escalation", "malware_alert",
}


def extract_hour(timestamp: str | None, fallback: int = 12) -> int:
    """Parse ISO timestamp hour of day safely."""
    if not timestamp:
        return fallback
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        return dt.hour
    except ValueError:
        return fallback


def event_to_anomaly_features(event: dict[str, Any]) -> dict[str, float]:
    """Convert a normalized security event dict into numeric anomaly features."""
    import math

    failed = float(event.get("failed_attempts", 0) or 0)
    distinct_ips = float(event.get("distinct_ips_24h", 1) or 1)
    bytes_tx = float(event.get("bytes_transferred", 0) or 0)
    port = int(event.get("destination_port") or event.get("port") or 443)
    hour = int(event.get("hour_of_day") if event.get("hour_of_day") is not None else extract_hour(event.get("timestamp")))
    event_type = str(event.get("event_type", "")).lower()

    is_off_hours = 1.0 if (hour < 6 or hour >= 22) else 0.0
    is_priv_port = 1.0 if port in {21, 22, 23, 445, 3389, 5900} else 0.0
    is_suspicious_type = 1.0 if event_type in SUSPICIOUS_EVENT_TYPES else 0.0

    return {
        "failed_attempts": failed,
        "distinct_ips_24h": distinct_ips,
        "bytes_transferred_log": round(math.log1p(max(0.0, bytes_tx)), 4),
        "is_privileged_port": is_priv_port,
        "is_off_hours": is_off_hours,
        "is_suspicious_event_type": is_suspicious_type,
    }


def build_anomaly_dataframe(events: list[dict[str, Any]]) -> pd.DataFrame:
    """Create a DataFrame of anomaly features from a list of security event dicts."""
    rows = [
        [feats[col] for col in ANOMALY_FEATURE_ORDER]
        for feats in (event_to_anomaly_features(e) for e in events)
    ]
    return pd.DataFrame(rows, columns=ANOMALY_FEATURE_ORDER)
