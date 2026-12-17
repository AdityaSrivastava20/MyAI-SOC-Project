"""Lexical + semantic reranker for retrieved RAG chunks."""

from __future__ import annotations

import re
from typing import Any


def rerank_results(query: str, results: list[dict[str, Any]], top_k: int = 3) -> list[dict[str, Any]]:
    """Combine vector cosine similarity with exact security-term overlap."""
    query_terms = set(re.findall(r"[a-z0-9_.\-]+", query.lower()))
    reranked = []
    for item in results:
        doc_terms = set(re.findall(r"[a-z0-9_.\-]+", item["text"].lower()))
        overlap = len(query_terms & doc_terms) / max(len(query_terms), 1)
        combined = round(0.65 * float(item.get("score", 0.0)) + 0.35 * overlap, 4)
        reranked.append({**item, "rerank_score": combined})
    reranked.sort(key=lambda x: x["rerank_score"], reverse=True)
    return reranked[:top_k]
