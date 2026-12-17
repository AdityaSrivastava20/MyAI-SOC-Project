"""Correlation engine turning raw alert clusters into structured incident candidates."""

from __future__ import annotations

from typing import Any

from ai.alert_classification.severity import SEVERITY_RANK, SeverityLevel
from ai.alert_correlation.graph_clustering import build_alert_clusters


class CorrelationEngine:
    """Correlate individual alerts into multi-stage security incidents."""

    def __init__(self, similarity_threshold: float = 0.45, window_minutes: int = 120) -> None:
        self.similarity_threshold = similarity_threshold
        self.window_minutes = window_minutes

    def correlate(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Cluster alerts and synthesize correlated incident summaries."""
        clusters = build_alert_clusters(
            alerts,
            similarity_threshold=self.similarity_threshold,
            window_minutes=self.window_minutes,
        )

        incidents: list[dict[str, Any]] = []
        for idx, cluster in enumerate(clusters, start=1):
            members = cluster["alerts"]
            # Escalate severity when multiple stages correlate
            max_sev = SeverityLevel.NORMAL
            max_risk = 0
            source_ips: set[str] = set()
            users: set[str] = set()
            categories: list[str] = []

            for a in members:
                sev_str = str(a.get("severity", "LOW")).upper()
                try:
                    sev_enum = SeverityLevel(sev_str)
                except ValueError:
                    sev_enum = SeverityLevel.LOW
                if SEVERITY_RANK[sev_enum] > SEVERITY_RANK[max_sev]:
                    max_sev = sev_enum
                max_risk = max(max_risk, int(a.get("risk_score_100", 0) or 0))
                if a.get("source_ip"):
                    source_ips.add(str(a["source_ip"]))
                if a.get("username"):
                    users.add(str(a["username"]))
                if a.get("category") and a["category"] not in categories:
                    categories.append(str(a["category"]))

            # Multi-stage escalation bonus
            if len(members) >= 3 and max_sev == SeverityLevel.HIGH:
                max_sev = SeverityLevel.CRITICAL
            correlated_risk = min(100, max_risk + max(0, (len(members) - 1) * 5))

            primary_ip = next(iter(source_ips), "multiple")
            primary_cat = " -> ".join(categories[:3]) if categories else "Correlated Threat Activity"

            incidents.append({
                "incident_code": f"INCIDENT-{1000 + idx}",
                "title": f"{primary_cat} ({primary_ip})",
                "severity": max_sev.value,
                "risk_score_100": correlated_risk,
                "alert_count": len(members),
                "source_ips": sorted(source_ips),
                "affected_users": sorted(users),
                "categories": categories,
                "alerts": members,
                "graph_edges": cluster["edges"],
                "noise_reduction_pct": round((1.0 - 1.0 / len(members)) * 100, 1) if len(members) > 1 else 0.0,
            })

        return incidents


def correlate_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convenience wrapper for CorrelationEngine."""
    return CorrelationEngine().correlate(alerts)
