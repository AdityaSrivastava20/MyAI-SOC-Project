"""Batch embedding generator."""

from __future__ import annotations

from rag.embeddings.model import LocalSecurityEmbeddingModel


class EmbeddingGenerator:
    """Generate dense embeddings for texts and queries."""

    def __init__(self, dim: int = 256) -> None:
        self.model = LocalSecurityEmbeddingModel(dim=dim)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        return [self.model.embed(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        return self.model.embed(query)
