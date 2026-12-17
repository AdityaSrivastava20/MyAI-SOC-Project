"""Entity-to-entity relationship mapping for attack graphs."""

from __future__ import annotations

from typing import Any


def extract_relationships(evidence_items: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Build directed relationships (Source IP -> Target User/Host -> Event Type)."""
    edges: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in evidence_items:
        src = item.get("source_ip") or "external_source"
        target = item.get("hostname") or item.get("destination_ip") or item.get("username") or "target_asset"
        rel = str(item.get("event_type") or "observed")
        key = (str(src), str(target), rel)
        if key not in seen:
            seen.add(key)
            edges.append({"source": str(src), "target": str(target), "relation": rel})
    return edges
