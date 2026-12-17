"""Linux /var/log/auth.log parser."""

from __future__ import annotations

import re
from typing import Any

from ingestion import normalize_event

AUTH_RE = re.compile(
    r"(?P<status>Failed|Accepted)\s+password\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)",
    re.IGNORECASE,
)


def parse_auth_log(line: str) -> dict[str, Any]:
    """Parse an SSH/auth.log line into a normalized SecurityEvent."""
    m = AUTH_RE.search(line)
    if m:
        is_failed = m.group("status").lower() == "failed"
        return normalize_event({
            "source_type": "linux_auth",
            "username": m.group("user"),
            "source_ip": m.group("ip"),
            "destination_port": 22,
            "event_type": "failed_login" if is_failed else "successful_login",
            "failed_attempts": 10 if is_failed else 0,
            "message": line.strip(),
        })
    return normalize_event({"source_type": "linux_auth", "message": line.strip()})
