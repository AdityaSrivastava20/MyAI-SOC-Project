"""NLP text preprocessing and phishing signal extraction."""

from __future__ import annotations

import re

URGENCY_PHRASES = [
    "urgent", "immediately", "suspended", "within 2 hours", "within 24 hours",
    "final notice", "action required", "verify your", "expires today", "limited",
    "unauthorized", "lock your", "right now", "failure to",
]

CREDENTIAL_AND_PAYMENT_PHRASES = [
    "password", "ssn", "credit card", "bank", "wire transfer", "verify account",
    "confirm your", "login", "signin", "sso", "enable macros", "seed phrase",
    "billing", "customs fee", "payroll",
]


def clean_text(text: str) -> str:
    """Lowercase and normalize whitespace/punctuation while preserving tokens."""
    text = text.lower()
    text = re.sub(r"https?://\S+", " URL_TOKEN ", text)
    text = re.sub(r"[^a-z0-9_\s]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def extract_phishing_signals(subject: str, body: str, sender: str = "", urls: list[str] | None = None) -> dict:
    """Extract interpretable NLP and metadata phishing indicators."""
    combined = f"{subject} {body}".lower()
    urgency_hits = [p for p in URGENCY_PHRASES if p in combined]
    cred_hits = [p for p in CREDENTIAL_AND_PAYMENT_PHRASES if p in combined]

    sender_suspicious = False
    if sender:
        sender_lower = sender.lower()
        sender_suspicious = any(
            ext in sender_lower for ext in (".xyz", ".tk", ".ml", ".gq", ".top", ".pw", "micros0ft", "paypa1")
        ) or ("ceo" in sender_lower and "gmail.com" in sender_lower)

    return {
        "urgency_hits": urgency_hits,
        "credential_hits": cred_hits,
        "sender_suspicious": sender_suspicious,
        "url_count": len(urls or []),
    }
