"""Domain indicator analysis backed by local TI cache."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_TI_DB = Path(__file__).resolve().parents[2] / "data" / "threat_intelligence" / "local_ti_cache.db"

KNOWN_MALICIOUS_DOMAINS = {
    "malware.wicar.org": ("malware_distribution", "AI-SOC TI Feed"),
    "wicar.org": ("malware_test_domain", "AI-SOC TI Feed"),
    "eicar.org": ("malware_test_domain", "AI-SOC TI Feed"),
    "testsafebrowsing.appspot.com": ("phishing_malware_test", "SafeBrowsing Test Feed"),
    "secure-login-example.xyz": ("phishing", "AI-SOC TI Feed"),
    "paypa1-verify-account.top": ("brand_impersonation", "AI-SOC TI Feed"),
}


def analyze_domain(domain: str, db_path: Path | None = None) -> dict[str, Any]:
    path = db_path or DEFAULT_TI_DB
    cleaned = domain.lower().strip()
    if cleaned in KNOWN_MALICIOUS_DOMAINS:
        threat_type, source = KNOWN_MALICIOUS_DOMAINS[cleaned]
        return {
            "indicator": cleaned,
            "type": "domain",
            "reputation": "malicious",
            "threat_type": threat_type,
            "source": source,
            "confidence": 0.96,
        }
    if path.exists():
        with sqlite3.connect(path) as conn:
            row = conn.execute(
                "SELECT reputation, threat_type, country, asn, source, confidence FROM ioc_cache WHERE indicator_type='domain' AND indicator=?",
                (cleaned,),
            ).fetchone()
            if row:
                return {
                    "indicator": cleaned,
                    "type": "domain",
                    "reputation": row[0],
                    "threat_type": row[1],
                    "source": row[4],
                    "confidence": float(row[5]),
                }
    suspicious_tld = any(cleaned.endswith(f".{t}") for t in ("xyz", "tk", "ml", "gq", "top", "pw"))
    return {
        "indicator": cleaned,
        "type": "domain",
        "reputation": "suspicious" if suspicious_tld else "neutral",
        "threat_type": "high_risk_tld" if suspicious_tld else "none",
        "source": "heuristic_ti",
        "confidence": 0.65 if suspicious_tld else 0.5,
    }
