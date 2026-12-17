"""Unified AI-SOC Risk Engine combining ML scores, behavioral rules, and threat intelligence."""

from __future__ import annotations

from typing import Any

from ai.alert_classification.classifier import classify_alert
from ai.risk_engine.confidence import calibrate_confidence
from ai.risk_engine.risk_rules import evaluate_risk_rules


class RiskEngine:
    """Compute final normalized risk score (0..1 and 0..100), severity, category, and confidence."""

    def score(
        self,
        base_ml_score: float,
        event: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
        reasons: list[str] | None = None,
    ) -> dict[str, Any]:
        event = event or {}
        context = context or {}
        combined_reasons = list(reasons or [])

        rule_bonus, rule_reasons = evaluate_risk_rules(context)
        combined_reasons.extend(r for r in rule_reasons if r not in combined_reasons)

        final_score = round(min(1.0, max(0.0, base_ml_score + rule_bonus)), 4)
        score_100 = int(round(final_score * 100))

        ti_confirmed = str(context.get("ti_reputation", "")).lower() in {"malicious", "known_c2", "blacklisted"}
        signals = [base_ml_score]
        if rule_bonus > 0:
            signals.append(min(1.0, base_ml_score + rule_bonus))

        confidence = calibrate_confidence(signals, ti_confirmed=ti_confirmed)
        classification = classify_alert(event, score_100)

        return {
            "risk_score": final_score,
            "risk_score_100": score_100,
            "confidence": confidence,
            "confidence_pct": int(round(confidence * 100)),
            "severity": classification["severity"],
            "category": classification["category"],
            "reasons": combined_reasons or ["Automated risk scoring completed"],
        }


def compute_risk_score(
    base_ml_score: float,
    event: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper for RiskEngine.score."""
    return RiskEngine().score(base_ml_score=base_ml_score, event=event, context=context, reasons=reasons)
