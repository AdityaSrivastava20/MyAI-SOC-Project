"""Investigation correlation engine wrapper."""

from __future__ import annotations

from typing import Any

from ai.alert_correlation.correlation_engine import correlate_alerts
from investigation.correlation.relationships import extract_relationships


def correlate_incident_evidence(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "correlated_groups": correlate_alerts(alerts),
        "relationships": extract_relationships(alerts),
    }
