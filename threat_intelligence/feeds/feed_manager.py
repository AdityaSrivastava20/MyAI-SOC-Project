"""Threat intelligence feed manager orchestrating SQLite cache population and event enrichment."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from threat_intelligence.enrichment.whois_lookup import lookup_whois
from threat_intelligence.feeds.alienvault_otx import fetch_otx_indicators
from threat_intelligence.feeds.feed_parser import parse_feed_entries
from threat_intelligence.ioc.domain_analyzer import analyze_domain
from threat_intelligence.ioc.hash_analyzer import analyze_hash
from threat_intelligence.ioc.ioc_extractor import extract_iocs_from_event
from threat_intelligence.ioc.ip_analyzer import analyze_ip
from threat_intelligence.mitre.technique_mapper import map_event_to_mitre

DEFAULT_TI_DB = Path(__file__).resolve().parents[2] / "data" / "threat_intelligence" / "local_ti_cache.db"


def init_ti_cache(db_path: Path | None = None) -> Path:
    """Create the local SQLite TI cache schema if missing and seed OTX indicators."""
    path = db_path or DEFAULT_TI_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ioc_cache (
                indicator TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                reputation TEXT NOT NULL,
                threat_type TEXT,
                country TEXT,
                asn TEXT,
                source TEXT,
                confidence REAL
            )
            """
        )
        entries = parse_feed_entries(fetch_otx_indicators())
        for e in entries:
            conn.execute(
                """
                INSERT OR REPLACE INTO ioc_cache
                (indicator, indicator_type, reputation, threat_type, country, asn, source, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    e["indicator"],
                    e["indicator_type"],
                    e["reputation"],
                    e["threat_type"],
                    e["country"],
                    e["asn"],
                    e["source"],
                    e["confidence"],
                ),
            )
        conn.commit()
    return path


def enrich_event_with_ti(event: dict[str, Any], db_path: Path | None = None) -> dict[str, Any]:
    """Extract IOCs, enrich reputation/WHOIS, and map MITRE ATT&CK for an event."""
    path = db_path or DEFAULT_TI_DB
    iocs = extract_iocs_from_event(event)
    ip_intel = [analyze_ip(ip, db_path=path) for ip in iocs["ips"]]
    domain_intel = [{**analyze_domain(d, db_path=path), "whois": lookup_whois(d)} for d in iocs["domains"]]
    hash_intel = [analyze_hash(h, db_path=path) for h in iocs["hashes"]]
    mitre = map_event_to_mitre(event)

    reputations = [x["reputation"] for x in (ip_intel + domain_intel + hash_intel)]
    highest_rep = "malicious" if "malicious" in reputations else ("suspicious" if "suspicious" in reputations else "neutral")

    return {
        "iocs": iocs,
        "ip_intelligence": ip_intel,
        "domain_intelligence": domain_intel,
        "hash_intelligence": hash_intel,
        "highest_reputation": highest_rep,
        "mitre_attck": mitre,
    }
