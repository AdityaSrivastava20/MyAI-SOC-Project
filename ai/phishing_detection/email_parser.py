"""Email and message parsing utilities for phishing detection."""

from __future__ import annotations

import re
from dataclasses import dataclass

URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


@dataclass
class ParsedEmail:
    """Normalized email representation."""

    sender: str
    subject: str
    body: str
    urls: list[str]
    combined_text: str


def parse_email_content(subject: str = "", body: str = "", sender: str = "") -> ParsedEmail:
    """Extract embedded URLs and combine subject/body/sender fields."""
    combined = f"{subject}\n{body}".strip()
    urls = URL_REGEX.findall(combined)
    return ParsedEmail(
        sender=sender.strip(),
        subject=subject.strip(),
        body=body.strip(),
        urls=list(dict.fromkeys(urls)),
        combined_text=f"From: {sender} | Subject: {subject} | {body}".strip(),
    )
