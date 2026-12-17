"""Attack timeline builder transforming raw alerts into kill-chain stages."""

from __future__ import annotations

from typing import Any

from investigation.timeline.event_ordering import order_events_chronologically

STAGE_LABELS = {
    "port_scan": "Reconnaissance / Port Scanning",
    "Port Scanning": "Reconnaissance / Port Scanning",
    "failed_login": "Credential Access / Brute Force",
    "Brute Force": "Credential Access / Brute Force",
    "credential_attack": "Credential Access / Password Spray",
    "successful_login": "Initial Access / Valid Account Login",
    "suspicious_command": "Execution / Suspicious Command",
    "privilege_escalation": "Privilege Escalation",
    "phishing": "Initial Access / Phishing Delivery",
    "dos_activity": "Impact / Denial of Service",
}


def build_attack_timeline(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order events chronologically and label each step with its attack stage."""
    ordered = order_events_chronologically(events)
    timeline = []
    for idx, ev in enumerate(ordered, start=1):
        ev_type = str(ev.get("event_type") or ev.get("category") or "security_event")
        stage = STAGE_LABELS.get(ev_type, ev_type.replace("_", " ").title())
        timeline.append({
            "step": idx,
            "timestamp": str(ev.get("timestamp", "")),
            "stage": stage,
            "event_type": ev_type,
            "source_ip": ev.get("source_ip"),
            "username": ev.get("username"),
            "hostname": ev.get("hostname"),
            "severity": ev.get("severity", "MEDIUM"),
            "description": ev.get("summary") or ev.get("message") or ev.get("title") or stage,
        })
    return timeline
