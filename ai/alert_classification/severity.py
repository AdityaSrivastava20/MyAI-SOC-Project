"""Severity taxonomy and score-to-severity mapping."""

from __future__ import annotations

from enum import Enum


class SeverityLevel(str, Enum):
    NORMAL = "NORMAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK = {
    SeverityLevel.NORMAL: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


def map_score_to_severity(risk_score_100: int) -> SeverityLevel:
    """Map a 0-100 risk score to NORMAL, LOW, MEDIUM, HIGH, or CRITICAL."""
    if risk_score_100 >= 85:
        return SeverityLevel.CRITICAL
    if risk_score_100 >= 65:
        return SeverityLevel.HIGH
    if risk_score_100 >= 40:
        return SeverityLevel.MEDIUM
    if risk_score_100 >= 20:
        return SeverityLevel.LOW
    return SeverityLevel.NORMAL
