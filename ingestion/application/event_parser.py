"""Application event parser."""

from __future__ import annotations

from typing import Any

from ingestion import normalize_event


def parse_application_event(record: dict[str, Any]) -> dict[str, Any]:
    return normalize_event({**record, "source_type": record.get("source_type") or "application"})
