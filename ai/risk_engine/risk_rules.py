"""Deterministic domain/context risk rules augmenting ML model outputs."""

from __future__ import annotations

from typing import Any


def evaluate_risk_rules(context: dict[str, Any]) -> tuple[float, list[str]]:
    """Evaluate contextual security risk multipliers and return (bonus_score [0..0.5], reasons)."""
    bonus = 0.0
    reasons: list[str] = []

    ti_reputation = str(context.get("ti_reputation", "")).lower()
    if ti_reputation in {"malicious", "known_c2", "blacklisted"}:
        bonus += 0.25
        reasons.append("Threat intelligence indicates known malicious indicator")
    elif ti_reputation == "suspicious":
        bonus += 0.12
        reasons.append("Threat intelligence flagged indicator as suspicious")

    asset_criticality = str(context.get("asset_criticality", "standard")).lower()
    if asset_criticality in {"critical", "domain_controller", "production"}:
        bonus += 0.12
        reasons.append(f"High-value target asset ({asset_criticality})")

    if context.get("privilege_escalation"):
        bonus += 0.20
        reasons.append("Privilege escalation activity observed")

    if context.get("successful_after_failures"):
        bonus += 0.18
        reasons.append("Successful login immediately following repeated failures")

    return round(min(0.50, bonus), 4), reasons
