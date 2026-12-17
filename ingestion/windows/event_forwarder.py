"""Windows event forwarder adapter."""

from __future__ import annotations

from typing import Any

from ingestion.windows.event_parser import parse_windows_event


def forward_windows_events(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [parse_windows_event(r) for r in records]
