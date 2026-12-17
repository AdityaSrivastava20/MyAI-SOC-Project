"""Syslog receiver batch adapter."""

from __future__ import annotations

from typing import Any

from ingestion.syslog.parser import parse_syslog


class SyslogReceiver:
    """Ingest and normalize batches of raw syslog messages."""

    def ingest_lines(self, lines: list[str]) -> list[dict[str, Any]]:
        return [parse_syslog(line) for line in lines if line.strip()]
