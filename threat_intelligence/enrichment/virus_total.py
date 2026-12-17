"""VirusTotal enrichment adapter (uses VIRUSTOTAL_API_KEY when set, else local TI cache)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from threat_intelligence.ioc.domain_analyzer import analyze_domain
from threat_intelligence.ioc.hash_analyzer import analyze_hash
from threat_intelligence.ioc.ip_analyzer import analyze_ip


def enrich_indicator_vt(indicator: str, indicator_type: str = "ip") -> dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if api_key and indicator_type == "ip":
        try:
            resp = httpx.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
                headers={"x-apikey": api_key},
                timeout=5.0,
            )
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                return {
                    "indicator": indicator,
                    "source": "virustotal_api",
                    "malicious_engines": malicious,
                    "reputation": "malicious" if malicious > 0 else "clean",
                }
        except Exception:
            pass

    if indicator_type == "ip":
        return analyze_ip(indicator)
    if indicator_type == "domain":
        return analyze_domain(indicator)
    return analyze_hash(indicator)
