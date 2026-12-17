"""Lightweight SQLite-backed vector collection client compatible with Chroma-style queries."""

from __future__ import annotations

import json
import math
import sqlite3
from pathlib import Path
from typing import Any


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(dot / (na * nb), 6)


class LocalVectorCollection:
    """Persistent SQLite vector store collection with cosine-similarity search."""

    def __init__(self, name: str, db_path: Path | None = None) -> None:
        self.name = name
        self.db_path = db_path or Path("./data/vector_store/rag_vectors.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_table()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_table(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_chunks (
                    collection_name TEXT NOT NULL,
                    chunk_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    PRIMARY KEY (collection_name, chunk_id)
                )
                """
            )
            conn.commit()

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM vector_chunks WHERE collection_name = ?",
                (self.name,),
            ).fetchone()
            return int(row[0]) if row else 0

    def upsert(self, records: list[dict[str, Any]], embeddings: list[list[float]]) -> None:
        with self._connect() as conn:
            for rec, emb in zip(records, embeddings):
                meta = {
                    "doc_id": rec.get("doc_id", ""),
                    "title": rec.get("title", "SOP Document"),
                    "category": rec.get("category", "general"),
                    "chunk_index": rec.get("chunk_index", 0),
                }
                conn.execute(
                    """
                    INSERT OR REPLACE INTO vector_chunks
                    (collection_name, chunk_id, text, metadata_json, embedding_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        self.name,
                        rec["id"],
                        rec["text"],
                        json.dumps(meta),
                        json.dumps(emb),
                    ),
                )
            conn.commit()

    def query(self, query_embedding: list[float], top_k: int = 5) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT chunk_id, text, metadata_json, embedding_json FROM vector_chunks WHERE collection_name = ?",
                (self.name,),
            ).fetchall()

        scored: list[dict[str, Any]] = []
        for chunk_id, text, meta_json, emb_json in rows:
            emb = json.loads(emb_json)
            score = _cosine_similarity(query_embedding, emb)
            scored.append(
                {
                    "id": chunk_id,
                    "text": text,
                    "metadata": json.loads(meta_json),
                    "score": score,
                }
            )
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]
