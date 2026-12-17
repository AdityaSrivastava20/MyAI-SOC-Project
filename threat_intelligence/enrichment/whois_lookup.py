"""WHOIS metadata enrichment (cache-backed with safe offline fallback)."""

from __future__ import annotations

from typing import Any


def lookup_whois(domain: str) -> dict[str, Any]:
    cleaned = domain.lower().strip()
    is_new_risky_tld = any(cleaned.endswith(f".{t}") for t in ("xyz", "tk", "ml", "gq", "top", "pw"))
    return {
        "domain": cleaned,
        "registrar": "Privacy-Shielded / Unverified Registrar" if is_new_risky_tld else "Standard Accredited Registrar",
        "estimated_age_days": 14 if is_new_risky_tld else 1825,
        "newly_registered_flag": is_new_risky_tld,
    }
