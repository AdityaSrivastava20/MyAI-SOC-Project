"""Syslog line parser normalizing RFC-3164/5424 style entries."""

from __future__ import annotations

import re
from typing import Any

from ingestion import normalize_event

SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-\./]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_syslog(line: str) -> dict[str, Any]:
    """Parse a raw syslog line into canonical SecurityEvent format."""
    m = SYSLOG_RE.match(line.strip())
    host = m.group("host") if m else "unknown-host"
    msg = m.group("msg") if m else line.strip()
    ips = IP_RE.findall(msg)
    lowered = msg.lower()
    event_type = "failed_login" if "failed" in lowered else ("successful_login" if "accepted" in lowered else "syslog_event")
    return normalize_event({
        "source_type": "syslog",
        "hostname": host,
        "source_ip": ips[0] if ips else None,
        "event_type": event_type,
        "failed_attempts": 5 if "failed" in lowered else 0,
        "message": msg,
    })
