"""Pairwise similarity scoring between alerts across entity, IP, temporal, and attack stage axes."""

from __future__ import annotations

from datetime import datetime
from typing import Any


def _parse_ts(value: str | datetime | None) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def compute_alert_similarity(a: dict[str, Any], b: dict[str, Any], window_minutes: int = 120) -> tuple[float, list[str]]:
    """Compute similarity [0..1] and matching correlation keys between two alert dicts."""
    score = 0.0
    reasons: list[str] = []

    src_a, src_b = a.get("source_ip"), b.get("source_ip")
    if src_a and src_b and src_a == src_b:
        score += 0.45
        reasons.append(f"shared_source_ip:{src_a}")

    user_a, user_b = a.get("username"), b.get("username")
    if user_a and user_b and user_a == user_b:
        score += 0.30
        reasons.append(f"shared_user:{user_a}")

    host_a, host_b = a.get("hostname") or a.get("destination_ip"), b.get("hostname") or b.get("destination_ip")
    if host_a and host_b and host_a == host_b:
        score += 0.20
        reasons.append(f"shared_target:{host_a}")

    ts_a, ts_b = _parse_ts(a.get("timestamp")), _parse_ts(b.get("timestamp"))
    if ts_a and ts_b:
        diff_min = abs((ts_a - ts_b).total_seconds()) / 60.0
        if diff_min <= window_minutes:
            score += 0.15
            reasons.append("within_time_window")
        elif diff_min > window_minutes * 4:
            score *= 0.5

    return round(min(1.0, score), 4), reasons
