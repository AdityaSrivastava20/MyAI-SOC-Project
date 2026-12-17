"""Threat feed payload parser normalizing external IOC records."""

from __future__ import annotations

from typing import Any


def parse_feed_entries(entries: list[dict[str, Any]], source_name: str = "threat_feed") -> list[dict[str, Any]]:
    normalized = []
    for entry in entries:
        if not entry.get("indicator"):
            continue
        normalized.append({
            "indicator": str(entry["indicator"]).strip().lower(),
            "indicator_type": str(entry.get("indicator_type", "ip")).lower(),
            "reputation": str(entry.get("reputation", "malicious")).lower(),
            "threat_type": str(entry.get("threat_type", "suspicious_activity")),
            "country": str(entry.get("country", "UNKNOWN")),
            "asn": str(entry.get("asn", "UNKNOWN")),
            "source": str(entry.get("source", source_name)),
            "confidence": float(entry.get("confidence", 0.90)),
        })
    return normalized
