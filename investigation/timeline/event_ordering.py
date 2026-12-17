"""Chronological ordering for incident events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _sort_key(item: dict[str, Any]) -> datetime:
    raw = item.get("timestamp")
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if raw:
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.min.replace(tzinfo=timezone.utc)


def order_events_chronologically(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(events, key=_sort_key)
