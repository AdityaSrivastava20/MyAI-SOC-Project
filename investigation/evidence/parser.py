"""Parse and sanitize evidence records."""

from __future__ import annotations

from typing import Any

from rag.retrieval.context_builder import sanitize_untrusted_text


def parse_evidence_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": item.get("timestamp", ""),
        "source_type": item.get("source_type", "alert"),
        "source_ip": item.get("source_ip"),
        "destination_ip": item.get("destination_ip"),
        "username": item.get("username"),
        "hostname": item.get("hostname"),
        "event_type": item.get("event_type") or item.get("category", "security_event"),
        "severity": item.get("severity", "MEDIUM"),
        "summary": sanitize_untrusted_text(str(item.get("message") or item.get("title") or "")),
    }
