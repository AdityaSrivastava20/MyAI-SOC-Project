"""Parse markdown/text security playbooks and documentation."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def parse_document(path: Path) -> dict[str, Any]:
    """Read a markdown or text file and extract title and cleaned content."""
    text = path.read_text(encoding="utf-8")
    title_match = re.search(r"^#\s+(.+)$", text, flags=re.MULTILINE)
    title = title_match.group(1).strip() if title_match else path.stem.replace("_", " ").title()
    return {
        "doc_id": str(path.name),
        "title": title,
        "source_path": str(path),
        "category": path.parent.name,
        "content": text.strip(),
    }
