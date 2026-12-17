"""Semantic RAG search engine over cybersecurity playbooks, MITRE docs, and SOPs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rag.embeddings.generator import EmbeddingGenerator
from rag.retrieval.context_builder import build_grounded_context
from rag.retrieval.reranker import rerank_results
from rag.vector_store.collections import build_soc_knowledge_collection


class RAGSearchEngine:
    """Retrieve and rerank relevant cybersecurity knowledge for an incident or query."""

    def __init__(self, docs_dir: Path | None = None, db_path: Path | None = None) -> None:
        self.embedder = EmbeddingGenerator()
        self.collection = build_soc_knowledge_collection(docs_dir=docs_dir, db_path=db_path)

    def retrieve(self, query: str, top_k: int = 3) -> dict[str, Any]:
        q_emb = self.embedder.embed_query(query)
        raw_hits = self.collection.query(q_emb, top_k=max(top_k * 2, 6))
        top_hits = rerank_results(query, raw_hits, top_k=top_k)
        return {
            "query": query,
            "chunks": top_hits,
            "context": build_grounded_context(top_hits),
        }
