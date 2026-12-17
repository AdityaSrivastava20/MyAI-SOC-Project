"""Unified alert classification combining severity and attack taxonomy."""

from __future__ import annotations

from typing import Any

from ai.alert_classification.severity import map_score_to_severity
from ai.alert_classification.triage_model import predict_attack_category


def classify_alert(event: dict[str, Any], risk_score_100: int) -> dict[str, Any]:
    """Classify an event/alert into severity and attack category."""
    severity = map_score_to_severity(risk_score_100)
    category, cat_conf = predict_attack_category(event)

    if severity.value == "NORMAL":
        category = "Normal Activity"

    return {
        "severity": severity.value,
        "category": category,
        "category_confidence": cat_conf,
    }
