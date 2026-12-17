"""Prompt-injection-safe RAG context builder."""

from __future__ import annotations

import re
from typing import Any

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+prompt",
    r"you\s+are\s+now\s+",
    r"disregard\s+safety",
]


def sanitize_untrusted_text(text: str) -> str:
    """Strip or neutralize common prompt-injection phrases inside untrusted logs or emails."""
    sanitized = text
    for pat in INJECTION_PATTERNS:
        sanitized = re.sub(pat, "[REDACTED_UNTRUSTED_DIRECTIVE]", sanitized, flags=re.IGNORECASE)
    return sanitized


def build_grounded_context(retrieved_chunks: list[dict[str, Any]]) -> str:
    """Format retrieved SOP and MITRE chunks into a grounded reference block."""
    if not retrieved_chunks:
        return "No matching internal SOP chunks retrieved."
    sections = []
    for idx, ch in enumerate(retrieved_chunks, start=1):
        title = ch.get("metadata", {}).get("title", "SOP Document")
        score = ch.get("rerank_score", ch.get("score", 0.0))
        sections.append(f"[{idx}] {title} (relevance={score}):\n{ch['text']}")
    return "\n\n".join(sections)
