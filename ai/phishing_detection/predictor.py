"""Phishing prediction combining NLP model, lexical urgency signals, and embedded URL scans."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

from ai.phishing_detection.email_parser import parse_email_content
from ai.phishing_detection.text_preprocessing import clean_text, extract_phishing_signals
from ai.url_detection.predictor import predict_url

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "phishing_model.pkl"


class PhishingPredictor:
    """Classify emails/messages as SAFE, SUSPICIOUS, or PHISHING."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or DEFAULT_MODEL_PATH
        self._model = joblib.load(self.model_path) if self.model_path.exists() else None

    def reload(self) -> None:
        self._model = joblib.load(self.model_path) if self.model_path.exists() else None

    def predict(self, subject: str = "", body: str = "", sender: str = "") -> dict[str, Any]:
        """Analyze email/message content and return phishing probability and reasons."""
        parsed = parse_email_content(subject=subject, body=body, sender=sender)
        signals = extract_phishing_signals(subject, body, sender, parsed.urls)

        url_results = [predict_url(u) for u in parsed.urls[:5]]
        max_url_risk = max((r["risk_score"] for r in url_results), default=0.0)

        heuristic = 0.0
        if signals["urgency_hits"]:
            heuristic += min(0.35, 0.15 * len(signals["urgency_hits"]))
        if signals["credential_hits"]:
            heuristic += min(0.35, 0.15 * len(signals["credential_hits"]))
        if signals["sender_suspicious"]:
            heuristic += 0.25
        if max_url_risk >= 0.65:
            heuristic += 0.30
        heuristic = min(1.0, heuristic)

        nlp_prob = heuristic
        if self._model is not None:
            nlp_prob = float(self._model.predict_proba([clean_text(parsed.combined_text)])[0][1])

        phishing_prob = round(min(1.0, 0.55 * nlp_prob + 0.30 * heuristic + 0.15 * max_url_risk), 4)
        risk_score_100 = int(round(phishing_prob * 100))

        if phishing_prob >= 0.65:
            classification = "PHISHING"
        elif phishing_prob >= 0.38:
            classification = "SUSPICIOUS"
        else:
            classification = "LEGITIMATE"

        reasons: list[str] = []
        if signals["urgency_hits"]:
            reasons.append(f"Urgency/coercion phrases detected: {', '.join(signals['urgency_hits'][:4])}")
        if signals["credential_hits"]:
            reasons.append(f"Credential or financial request indicators: {', '.join(signals['credential_hits'][:4])}")
        if signals["sender_suspicious"]:
            reasons.append(f"Suspicious or lookalike sender address: {parsed.sender}")
        if max_url_risk >= 0.65:
            reasons.append("Contains high-risk malicious URL")
        if not reasons:
            reasons.append("No phishing coercion or spoofed link indicators detected")

        return {
            "sender": parsed.sender,
            "subject": parsed.subject,
            "phishing_probability": phishing_prob,
            "risk_score": phishing_prob,
            "risk_score_100": risk_score_100,
            "classification": classification,
            "reasons": reasons,
            "extracted_urls": parsed.urls,
            "url_assessments": url_results,
        }


_DEFAULT_PREDICTOR: PhishingPredictor | None = None


def predict_phishing(subject: str = "", body: str = "", sender: str = "") -> dict[str, Any]:
    """Convenience wrapper using a cached PhishingPredictor instance."""
    global _DEFAULT_PREDICTOR
    if _DEFAULT_PREDICTOR is None:
        _DEFAULT_PREDICTOR = PhishingPredictor()
    return _DEFAULT_PREDICTOR.predict(subject=subject, body=body, sender=sender)
