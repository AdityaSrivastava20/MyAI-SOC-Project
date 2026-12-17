"""Hybrid log anomaly predictor combining Isolation Forest, Autoencoder error, and behavioral rules."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

from ai.log_anomaly.preprocessing import ANOMALY_FEATURE_ORDER, build_anomaly_dataframe, event_to_anomaly_features

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "anomaly_model.pkl"


class AnomalyPredictor:
    """Detect behavioral log anomalies with explainable findings."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or DEFAULT_MODEL_PATH
        self._bundle = joblib.load(self.model_path) if self.model_path.exists() else None

    def reload(self) -> None:
        self._bundle = joblib.load(self.model_path) if self.model_path.exists() else None

    def predict(self, event: dict[str, Any]) -> dict[str, Any]:
        """Score a single normalized security event for behavioral anomaly."""
        feats = event_to_anomaly_features(event)
        df = build_anomaly_dataframe([event])

        reasons: list[str] = []
        rule_score = 0.0

        if feats["failed_attempts"] >= 10:
            rule_score += 0.45
            reasons.append(f"Excessive failed authentication attempts ({int(feats['failed_attempts'])})")
        elif feats["failed_attempts"] >= 4:
            rule_score += 0.22
            reasons.append(f"Elevated failed login count ({int(feats['failed_attempts'])})")

        if feats["distinct_ips_24h"] >= 4:
            rule_score += 0.25
            reasons.append(f"Multiple distinct source IPs in 24h ({int(feats['distinct_ips_24h'])})")

        if feats["is_off_hours"]:
            rule_score += 0.15
            reasons.append("Activity occurred during off-hours window")

        if feats["is_suspicious_event_type"]:
            rule_score += 0.25
            reasons.append(f"High-risk event type: {event.get('event_type', 'unknown')}")

        if feats["bytes_transferred_log"] >= 13.5:
            rule_score += 0.20
            reasons.append("Unusually large data transfer volume")

        rule_score = min(1.0, rule_score)

        iforest_score = rule_score
        ae_score = rule_score
        if isinstance(self._bundle, dict):
            iforest = self._bundle.get("iforest")
            autoencoder = self._bundle.get("autoencoder")
            if iforest is not None:
                # decision_function > 0 is normal, < 0 is anomalous
                raw_df = float(iforest.decision_function(df[ANOMALY_FEATURE_ORDER])[0])
                iforest_score = max(0.0, min(1.0, 0.5 - raw_df * 2.0))
            if autoencoder is not None:
                err = float(autoencoder.reconstruction_error(df[ANOMALY_FEATURE_ORDER])[0])
                thresh = max(float(getattr(autoencoder, "threshold", 1.0)), 1e-4)
                ae_score = max(0.0, min(1.0, err / (thresh * 2.0)))

        anomaly_score = round(min(1.0, 0.40 * iforest_score + 0.20 * ae_score + 0.40 * rule_score), 4)
        is_anomaly = anomaly_score >= 0.55

        if not reasons and is_anomaly:
            reasons.append("Statistical deviation from historical baseline detected by Isolation Forest")
        elif not reasons:
            reasons.append("Activity aligns with normal user/host baseline")

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_score,
            "anomaly_score_100": int(round(anomaly_score * 100)),
            "model_breakdown": {
                "isolation_forest": round(iforest_score, 4),
                "autoencoder": round(ae_score, 4),
                "behavioral_rules": round(rule_score, 4),
            },
            "reasons": reasons,
            "features": feats,
        }


_DEFAULT_PREDICTOR: AnomalyPredictor | None = None


def predict_log_anomaly(event: dict[str, Any]) -> dict[str, Any]:
    """Convenience wrapper using cached AnomalyPredictor."""
    global _DEFAULT_PREDICTOR
    if _DEFAULT_PREDICTOR is None:
        _DEFAULT_PREDICTOR = AnomalyPredictor()
    return _DEFAULT_PREDICTOR.predict(event)
