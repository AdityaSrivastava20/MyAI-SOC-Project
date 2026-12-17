"""MITRE ATT&CK tactic mapper."""

from __future__ import annotations

import json
from pathlib import Path

MAPPING_PATH = Path(__file__).resolve().parent / "attck_mapping.json"


def load_attck_mapping() -> dict:
    return json.loads(MAPPING_PATH.read_text(encoding="utf-8"))


def map_tactic(event_type: str, category: str = "") -> dict[str, str]:
    mapping = load_attck_mapping()
    key = event_type.lower().strip()
    if key in mapping:
        entry = mapping[key]
        return {"tactic": entry["tactic"], "tactic_id": entry["tactic_id"]}
    cat = category.lower()
    if "brute" in cat or "credential" in cat:
        return {"tactic": "Credential Access", "tactic_id": "TA0006"}
    if "scan" in cat:
        return {"tactic": "Discovery", "tactic_id": "TA0007"}
    if "phish" in cat:
        return {"tactic": "Initial Access", "tactic_id": "TA0001"}
    return {"tactic": "Execution", "tactic_id": "TA0002"}
