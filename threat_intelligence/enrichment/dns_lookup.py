"""DNS enrichment helper (safe passive metadata lookup)."""

from __future__ import annotations

import socket
from typing import Any


def lookup_dns(domain: str, allow_network: bool = False) -> dict[str, Any]:
    cleaned = domain.lower().strip()
    if allow_network:
        try:
            ip = socket.gethostbyname(cleaned)
            return {"domain": cleaned, "resolved_ip": ip, "status": "resolved"}
        except OSError:
            return {"domain": cleaned, "resolved_ip": None, "status": "unresolved"}
    return {"domain": cleaned, "resolved_ip": None, "status": "passive_mode"}
