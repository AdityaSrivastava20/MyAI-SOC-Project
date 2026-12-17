"""Alert correlation engine for grouping related security alerts into incidents."""

from ai.alert_correlation.correlation_engine import CorrelationEngine, correlate_alerts

__all__ = ["CorrelationEngine", "correlate_alerts"]
