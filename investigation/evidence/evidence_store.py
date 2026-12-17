"""In-memory and JSON-serializable evidence store per incident."""

from __future__ import annotations

from typing import Any


class EvidenceStore:
    """Store and deduplicate collected evidence items for an investigation."""

    def __init__(self) -> None:
        self._items: list[dict[str, Any]] = []

    def add_all(self, items: list[dict[str, Any]]) -> None:
        self._items.extend(items)

    def all(self) -> list[dict[str, Any]]:
        return list(self._items)

    def entities(self) -> dict[str, list[str]]:
        ips = sorted({str(i["source_ip"]) for i in self._items if i.get("source_ip")})
        users = sorted({str(i["username"]) for i in self._items if i.get("username")})
        hosts = sorted({str(i["hostname"]) for i in self._items if i.get("hostname")})
        return {"source_ips": ips, "users": users, "hosts": hosts}
