"""Threat-intelligence-backed evidence analyzer."""

from __future__ import annotations

from typing import Any

from threat_intelligence.feeds.feed_manager import enrich_event_with_ti


def analyze_evidence(evidence_items: list[dict[str, Any]]) -> dict[str, Any]:
    """Enrich all evidence items with IOC intelligence and MITRE ATT&CK mappings."""
    enrichments = [enrich_event_with_ti(item) for item in evidence_items]
    mitre_list = []
    seen_tech: set[str] = set()
    all_ips = {}
    all_domains = {}

    for enr in enrichments:
        m = enr["mitre_attck"]
        if m["technique_id"] not in seen_tech:
            seen_tech.add(m["technique_id"])
            mitre_list.append(m)
        for ip_info in enr["ip_intelligence"]:
            all_ips[ip_info["indicator"]] = ip_info
        for dom_info in enr["domain_intelligence"]:
            all_domains[dom_info["indicator"]] = dom_info

    return {
        "mitre_techniques": mitre_list,
        "ip_intelligence": list(all_ips.values()),
        "domain_intelligence": list(all_domains.values()),
    }
