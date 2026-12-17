"""In-process application telemetry event bus."""

from __future__ import annotations

from typing import Any, Callable

from ingestion.application.event_parser import parse_application_event


class ApplicationEventBus:
    """Lightweight pub-sub dispatcher for normalized application events."""

    def __init__(self) -> None:
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []

    def subscribe(self, handler: Callable[[dict[str, Any]], None]) -> None:
        self._subscribers.append(handler)

    def publish(self, raw_event: dict[str, Any]) -> dict[str, Any]:
        normalized = parse_application_event(raw_event)
        for handler in self._subscribers:
            handler(normalized)
        return normalized
