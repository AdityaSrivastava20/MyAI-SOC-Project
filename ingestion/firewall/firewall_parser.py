"""Firewall traffic log parser."""

from __future__ import annotations

from typing import Any

from ingestion import normalize_event


def parse_firewall_event(record: dict[str, Any]) -> dict[str, Any]:
    action = str(record.get("action", "ALLOW")).upper()
    port = int(record.get("destination_port") or record.get("dst_port") or 0)
    bytes_tx = int(record.get("bytes_transferred", 0) or 0)
    event_type = record.get("event_type") or ("port_scan" if action == "DENY" and port in {21, 22, 23, 3389} else "firewall_traffic")
    return normalize_event({
        **record,
        "source_type": "firewall",
        "action": action,
        "destination_port": port,
        "bytes_transferred": bytes_tx,
        "event_type": event_type,
    })
