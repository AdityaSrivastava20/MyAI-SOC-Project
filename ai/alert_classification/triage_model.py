"""Attack category triage model combining keyword patterns and event telemetry."""

from __future__ import annotations

from typing import Any

ATTACK_CATEGORIES: dict[str, tuple[str, ...]] = {
    "Brute Force": ("failed password", "brute force", "failed_login", "invalid user", "too many authentication"),
    "Port Scanning": ("port_scan", "syn scan", "nmap", "port sweep", "connection refused"),
    "Suspicious Authentication": ("impossible travel", "mfa", "off-hours", "unusual sign-in", "successful_login"),
    "DoS Activity": ("dos_activity", "syn flood", "rate limit", "ddos", "traffic spike"),
    "Malicious Network Activity": ("c2", "malicious-c2", "reverse shell", "payload.sh", "suspicious_command", "curl -s"),
    "Phishing": ("phishing", "credential", "verify account", "spoof", "malicious url"),
    "Credential Attack": ("credential_attack", "password spray", "dump", "privilege_escalation", "attachuserpolicy"),
}


def predict_attack_category(event: dict[str, Any]) -> tuple[str, float]:
    """Return (attack_category, category_confidence) for a security event."""
    blob = " ".join([
        str(event.get("event_type", "")),
        str(event.get("message", "")),
        str(event.get("command", "")),
        str(event.get("title", "")),
    ]).lower()

    best_category = "Malicious Network Activity"
    best_hits = 0
    for category, keywords in ATTACK_CATEGORIES.items():
        hits = sum(1 for kw in keywords if kw in blob)
        if hits > best_hits:
            best_hits = hits
            best_category = category

    if best_hits == 0:
        failed = int(event.get("failed_attempts", 0) or 0)
        if failed >= 10:
            return "Brute Force", 0.85
        return "Suspicious Authentication", 0.60

    confidence = min(0.98, 0.65 + 0.10 * best_hits)
    return best_category, round(confidence, 4)
