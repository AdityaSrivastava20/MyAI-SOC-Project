"""MITRE ATT&CK technique & sub-technique mapper with observed evidence."""

from __future__ import annotations

from typing import Any

from threat_intelligence.mitre.tactic_mapper import load_attck_mapping


def map_event_to_mitre(event: dict[str, Any]) -> dict[str, Any]:
    """Map a normalized event/alert to Tactic -> Technique -> Sub-Technique -> Observed Evidence."""
    mapping = load_attck_mapping()
    event_type = str(event.get("event_type", "")).lower().strip()
    category = str(event.get("category", "")).lower().strip()

    key = event_type
    if key not in mapping:
        if "brute" in category:
            key = "failed_login"
        elif "scan" in category:
            key = "port_scan"
        elif "phish" in category:
            key = "phishing"
        elif "credential" in category:
            key = "credential_attack"
        elif "dos" in category:
            key = "dos_activity"
        elif "suspicious_command" in str(event.get("message", "")).lower() or event.get("command"):
            key = "suspicious_command"
        else:
            key = "successful_login"

    entry = mapping.get(key, mapping["successful_login"])
    evidence = event.get("message") or event.get("command") or f"Observed {event_type or category}"

    return {
        "tactic": entry["tactic"],
        "tactic_id": entry["tactic_id"],
        "technique": entry["technique"],
        "technique_id": entry["technique_id"],
        "sub_technique": entry["sub_technique"],
        "sub_technique_id": entry["sub_technique_id"],
        "observed_evidence": str(evidence)[:280],
    }
