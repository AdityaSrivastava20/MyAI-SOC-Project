"""AlienVault OTX feed client with curated offline pulse fallback."""

from __future__ import annotations

import os
from typing import Any

import httpx

CURATED_OTX_PULSES = [
    {
        "indicator": "185.220.101.45",
        "indicator_type": "ip",
        "reputation": "malicious",
        "threat_type": "SSH Brute Force & Tor Exit Scanner",
        "country": "DE",
        "asn": "AS205100",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.96,
    },
    {
        "indicator": "91.132.147.22",
        "indicator_type": "ip",
        "reputation": "malicious",
        "threat_type": "Credential Stuffing Infrastructure",
        "country": "RU",
        "asn": "AS49505",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.93,
    },
    {
        "indicator": "45.155.205.11",
        "indicator_type": "ip",
        "reputation": "malicious",
        "threat_type": "Automated Port Scanner / C2",
        "country": "NL",
        "asn": "AS209588",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.94,
    },
    {
        "indicator": "194.26.135.88",
        "indicator_type": "ip",
        "reputation": "suspicious",
        "threat_type": "DDoS Amplification Bot",
        "country": "NL",
        "asn": "AS51395",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.88,
    },
    {
        "indicator": "103.21.244.19",
        "indicator_type": "ip",
        "reputation": "malicious",
        "threat_type": "Password Spraying Node",
        "country": "SG",
        "asn": "AS13335",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.89,
    },
    {
        "indicator": "secure-login-example.xyz",
        "indicator_type": "domain",
        "reputation": "malicious",
        "threat_type": "Credential Phishing Kit",
        "country": "UNKNOWN",
        "asn": "UNKNOWN",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.97,
    },
    {
        "indicator": "malicious-c2.xyz",
        "indicator_type": "domain",
        "reputation": "malicious",
        "threat_type": "Payload Dropper C2",
        "country": "UNKNOWN",
        "asn": "UNKNOWN",
        "source": "AlienVault-OTX-Pulse",
        "confidence": 0.98,
    },
]


def fetch_otx_indicators() -> list[dict[str, Any]]:
    """Fetch indicators from AlienVault OTX API if configured, else return curated local pulses."""
    api_key = os.getenv("ALIENVAULT_OTX_API_KEY", "").strip()
    if api_key:
        try:
            resp = httpx.get(
                "https://otx.alienvault.com/api/v1/pulses/subscribed",
                headers={"X-OTX-API-KEY": api_key},
                timeout=6.0,
            )
            if resp.status_code == 200:
                pulses = resp.json().get("results", [])
                items = []
                for p in pulses[:5]:
                    for ind in p.get("indicators", [])[:20]:
                        items.append({
                            "indicator": ind.get("indicator"),
                            "indicator_type": "ip" if ind.get("type") == "IPv4" else "domain",
                            "reputation": "malicious",
                            "threat_type": p.get("name", "OTX Pulse"),
                            "source": "AlienVault-OTX-Live",
                            "confidence": 0.92,
                        })
                if items:
                    return items
        except Exception:
            pass
    return list(CURATED_OTX_PULSES)
