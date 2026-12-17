"""IP indicator analysis backed by local TI SQLite cache and private/public range checks."""

from __future__ import annotations

import ipaddress
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_TI_DB = Path(__file__).resolve().parents[2] / "data" / "threat_intelligence" / "local_ti_cache.db"


def analyze_ip(ip: str, db_path: Path | None = None) -> dict[str, Any]:
    """Lookup IP reputation, ASN, country, and threat category."""
    path = db_path or DEFAULT_TI_DB
    try:
        addr = ipaddress.ip_address(ip)
        is_private = addr.is_private
    except ValueError:
        return {"indicator": ip, "type": "ip", "reputation": "unknown", "confidence": 0.0, "is_private": False}

    if is_private:
        return {
            "indicator": ip,
            "type": "ip",
            "reputation": "internal",
            "country": "INTERNAL",
            "asn": "RFC1918",
            "source": "network_policy",
            "confidence": 0.95,
            "is_private": True,
        }

    if path.exists():
        with sqlite3.connect(path) as conn:
            row = conn.execute(
                "SELECT reputation, threat_type, country, asn, source, confidence FROM ioc_cache WHERE indicator_type='ip' AND indicator=?",
                (ip,),
            ).fetchone()
            if row:
                return {
                    "indicator": ip,
                    "type": "ip",
                    "reputation": row[0],
                    "threat_type": row[1],
                    "country": row[2],
                    "asn": row[3],
                    "source": row[4],
                    "confidence": float(row[5]),
                    "is_private": False,
                }

    return {
        "indicator": ip,
        "type": "ip",
        "reputation": "neutral",
        "threat_type": "none",
        "country": "UNKNOWN",
        "asn": "UNKNOWN",
        "source": "local_ti_cache",
        "confidence": 0.5,
        "is_private": False,
    }
