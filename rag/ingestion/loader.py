"""Document loader scanning rag/documents/ recursively."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rag.ingestion.parser import parse_document

DEFAULT_DOCS_DIR = Path(__file__).resolve().parents[1] / "documents"


def load_documents(docs_dir: Path | None = None) -> list[dict[str, Any]]:
    """Load all .md and .txt files under the RAG documents directory."""
    root = docs_dir or DEFAULT_DOCS_DIR
    if not root.exists():
        return []
    docs: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in {".md", ".txt"}:
            docs.append(parse_document(path))
    return docs
