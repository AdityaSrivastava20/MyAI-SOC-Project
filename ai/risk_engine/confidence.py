"""Confidence calculation across multiple detection signals."""

from __future__ import annotations


def calibrate_confidence(signal_scores: list[float], ti_confirmed: bool = False) -> float:
    """Compute calibrated confidence [0.55..0.99] based on signal agreement and TI confirmation."""
    if not signal_scores:
        return 0.65
    avg = sum(signal_scores) / len(signal_scores)
    spread = max(signal_scores) - min(signal_scores) if len(signal_scores) > 1 else 0.0
    agreement_bonus = max(0.0, 0.20 * (1.0 - spread))
    extremity_bonus = abs(avg - 0.5) * 0.45
    ti_bonus = 0.08 if ti_confirmed else 0.0
    conf = 0.58 + agreement_bonus + extremity_bonus + ti_bonus
    return round(min(0.99, max(0.55, conf)), 4)
