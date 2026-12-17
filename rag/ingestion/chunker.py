"""Document chunking with overlap for RAG indexing."""

from __future__ import annotations

from typing import Any


def chunk_text(text: str, chunk_size: int = 450, overlap: int = 60) -> list[str]:
    """Split text into overlapping character-bounded chunks on word boundaries."""
    words = text.split()
    if not words:
        return []
    chunks: list[str] = []
    start = 0
    while start < len(words):
        current: list[str] = []
        length = 0
        idx = start
        while idx < len(words) and (length + len(words[idx]) + 1 <= chunk_size or not current):
            current.append(words[idx])
            length += len(words[idx]) + 1
            idx += 1
        chunks.append(" ".join(current))
        if idx >= len(words):
            break
        # Step back for overlap
        overlap_words = max(1, overlap // 6)
        start = max(start + 1, idx - overlap_words)
    return chunks


def chunk_documents(docs: list[dict[str, Any]], chunk_size: int = 450, overlap: int = 60) -> list[dict[str, Any]]:
    """Expand documents into indexed chunk records."""
    records: list[dict[str, Any]] = []
    for doc in docs:
        parts = chunk_text(doc["content"], chunk_size=chunk_size, overlap=overlap)
        for i, part in enumerate(parts):
            records.append({
                "id": f"{doc['doc_id']}::chunk_{i}",
                "doc_id": doc["doc_id"],
                "title": doc["title"],
                "category": doc["category"],
                "chunk_index": i,
                "text": part,
            })
    return records
