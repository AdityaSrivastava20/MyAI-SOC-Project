"""Firewall traffic batch logger."""

from __future__ import annotations

from typing import Any

from ingestion.firewall.firewall_parser import parse_firewall_event


def ingest_firewall_logs(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [parse_firewall_event(r) for r in records]
