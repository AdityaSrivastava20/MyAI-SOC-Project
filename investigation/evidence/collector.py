"""Collect evidence from alerts, events, URLs, and file hashes for an incident."""

from __future__ import annotations

from typing import Any

from investigation.evidence.evidence_store import EvidenceStore
from investigation.evidence.parser import parse_evidence_item


def collect_incident_evidence(alerts: list[dict[str, Any]]) -> EvidenceStore:
    store = EvidenceStore()
    store.add_all([parse_evidence_item(a) for a in alerts])
    return store
