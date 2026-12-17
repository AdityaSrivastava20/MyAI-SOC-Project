"""Extract IOCs (IPs, domains, URLs, hashes, emails) from text or structured event records."""

from __future__ import annotations

import re
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:xyz|tk|ml|gq|top|pw|ru|com|org|net|io|click|vip|buzz)\b", re.IGNORECASE)


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract deduplicated IOCs from arbitrary text."""
    urls = list(dict.fromkeys(URL_RE.findall(text)))
    ips = list(dict.fromkeys(IPV4_RE.findall(text)))
    emails = list(dict.fromkeys(EMAIL_RE.findall(text)))
    sha256s = list(dict.fromkeys(SHA256_RE.findall(text)))
    md5s = list(dict.fromkeys(MD5_RE.findall(text)))
    domains = list(dict.fromkeys(d.lower() for d in DOMAIN_RE.findall(text)))
    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "emails": emails,
        "hashes": sha256s + md5s,
    }


def extract_iocs_from_event(event: dict[str, Any]) -> dict[str, list[str]]:
    """Extract IOCs from both structured fields and free-text message of an event."""
    text = " ".join([
        str(event.get("message", "")),
        str(event.get("command", "")),
        str(event.get("url", "")),
    ])
    iocs = extract_iocs(text)
    for field in ("source_ip", "destination_ip"):
        val = event.get(field)
        if val and val not in iocs["ips"]:
            iocs["ips"].append(str(val))
    return iocs
