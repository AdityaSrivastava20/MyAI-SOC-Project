"""File hash IOC lookup backed by local TI cache and static hash reputation."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ai.malware_detection.hash_analyzer import KNOWN_MALICIOUS_HASHES

DEFAULT_TI_DB = Path(__file__).resolve().parents[2] / "data" / "threat_intelligence" / "local_ti_cache.db"


def analyze_hash(file_hash: str, db_path: Path | None = None) -> dict[str, Any]:
    h = file_hash.lower().strip()
    if h in KNOWN_MALICIOUS_HASHES:
        return {
            "indicator": h,
            "type": "hash",
            "reputation": "malicious",
            "threat_type": KNOWN_MALICIOUS_HASHES[h],
            "source": "builtin_malware_signatures",
            "confidence": 0.99,
        }
    path = db_path or DEFAULT_TI_DB
    if path.exists():
        with sqlite3.connect(path) as conn:
            row = conn.execute(
                "SELECT reputation, threat_type, source, confidence FROM ioc_cache WHERE indicator_type='hash' AND indicator=?",
                (h,),
            ).fetchone()
            if row:
                return {
                    "indicator": h,
                    "type": "hash",
                    "reputation": row[0],
                    "threat_type": row[1],
                    "source": row[2],
                    "confidence": float(row[3]),
                }
    return {"indicator": h, "type": "hash", "reputation": "unknown", "threat_type": "none", "confidence": 0.5}
