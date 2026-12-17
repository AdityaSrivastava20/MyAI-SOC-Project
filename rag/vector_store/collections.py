"""Build and cache the AI-SOC RAG knowledge collection."""

from __future__ import annotations

from pathlib import Path

from rag.embeddings.generator import EmbeddingGenerator
from rag.ingestion.chunker import chunk_documents
from rag.ingestion.loader import load_documents
from rag.vector_store.chroma_client import LocalVectorCollection


def build_soc_knowledge_collection(
    docs_dir: Path | None = None,
    db_path: Path | None = None,
    collection_name: str = "soc_knowledge",
) -> LocalVectorCollection:
    """Load SOPs, MITRE docs, and playbooks into a searchable vector collection."""
    collection = LocalVectorCollection(name=collection_name, db_path=db_path)
    if collection.count() == 0:
        docs = load_documents(docs_dir=docs_dir)
        chunks = chunk_documents(docs)
        if chunks:
            embedder = EmbeddingGenerator()
            embeddings = embedder.embed_texts([c["text"] for c in chunks])
            collection.upsert(chunks, embeddings)
    return collection
