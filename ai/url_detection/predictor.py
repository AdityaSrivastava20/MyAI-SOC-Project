"""Runtime URL detection predictor combining ML probabilities and security heuristics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from urllib.parse import urlparse

from ai.url_detection.features import FEATURE_ORDER, extract_url_features, features_to_vector
from ai.url_detection.preprocessing import normalize_url
from threat_intelligence.ioc.domain_analyzer import analyze_domain

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "url_model.pkl"


class URLPredictor:
    """Predict whether a URL is malicious, suspicious, or benign with explainable reasons."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or DEFAULT_MODEL_PATH
        self._model = self._load_model()

    def _load_model(self) -> Any:
        if self.model_path.exists():
            return joblib.load(self.model_path)
        return None

    def reload(self) -> None:
        """Reload model artifact from disk."""
        self._model = self._load_model()

    def predict(self, url: str) -> dict[str, Any]:
        """Analyze a URL and return risk score, classification, confidence, and reasons."""
        normalized = normalize_url(url)
        extracted = extract_url_features(normalized)
        feats = extracted.features

        # Heuristic baseline score (0..1)
        heuristic_score = 0.0
        if feats["high_risk_tld"]:
            heuristic_score += 0.25
        if feats["suspicious_keyword_count"] >= 2:
            heuristic_score += 0.28
        elif feats["suspicious_keyword_count"] == 1:
            heuristic_score += 0.14
        if feats["has_ip_address"]:
            heuristic_score += 0.30
        if feats["brand_impersonation"]:
            heuristic_score += 0.30
        if feats["has_http_in_query_or_path"]:
            heuristic_score += 0.22
        if not feats["is_https"]:
            heuristic_score += 0.10
        if feats["subdomain_count"] >= 2:
            heuristic_score += 0.12
        if feats["is_shortener"]:
            heuristic_score += 0.18
        if feats["entropy"] >= 4.35:
            heuristic_score += 0.10
        heuristic_score = min(1.0, heuristic_score)

        ml_prob = heuristic_score
        if self._model is not None:
            df = pd.DataFrame([features_to_vector(feats)], columns=FEATURE_ORDER)
            ml_prob = float(self._model.predict_proba(df)[0][1])

        risk_score = round(min(1.0, 0.65 * ml_prob + 0.35 * heuristic_score), 4)
        host = (urlparse(normalized).hostname or "").lower()
        reasons = list(extracted.reasons)
        if host in {"localhost", "127.0.0.1", "::1"}:
            return {
                "url": url,
                "normalized_url": normalized,
                "risk_score": 0.0,
                "risk_score_100": 0,
                "classification": "SAFE",
                "confidence": 0.99,
                "confidence_pct": 99,
                "advisory": "Local loopback development address.",
                "reasons": ["Localhost loopback address"],
                "features": feats,
            }
        if host:
            ti = analyze_domain(host)
            if ti.get("reputation") == "malicious":
                risk_score = max(risk_score, 0.92)
                reasons.insert(0, f"Matched malicious Threat Intelligence domain: {host} ({ti.get('threat_type', 'malware')})")
            elif ti.get("reputation") == "suspicious":
                risk_score = max(risk_score, 0.58)
        risk_score_100 = int(round(risk_score * 100))

        if risk_score >= 0.70:
            classification = "MALICIOUS"
            advisory = "This website exhibits high-risk phishing or malware indicators. Do not enter credentials or download files."
        elif risk_score >= 0.40:
            classification = "SUSPICIOUS"
            advisory = "This URL has unusual characteristics; verify the sender and domain before proceeding."
        else:
            classification = "SAFE"
            advisory = "No high-risk URL anomalies detected."

        confidence = round(min(0.99, max(0.60, 0.55 + abs(risk_score - 0.5) * 0.90)), 4)
        if not reasons:
            reasons = ["Standard domain structure and HTTPS transport"]

        return {
            "url": url,
            "normalized_url": normalized,
            "risk_score": risk_score,
            "risk_score_100": risk_score_100,
            "classification": classification,
            "confidence": confidence,
            "confidence_pct": int(round(confidence * 100)),
            "advisory": advisory,
            "reasons": reasons,
            "features": feats,
        }


_DEFAULT_PREDICTOR: URLPredictor | None = None


def predict_url(url: str) -> dict[str, Any]:
    """Convenience wrapper using a cached URLPredictor instance."""
    global _DEFAULT_PREDICTOR
    if _DEFAULT_PREDICTOR is None:
        _DEFAULT_PREDICTOR = URLPredictor()
    return _DEFAULT_PREDICTOR.predict(url)
