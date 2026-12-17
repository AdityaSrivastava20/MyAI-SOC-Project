"""Apache/Nginx access log parser."""

from __future__ import annotations

import re
from typing import Any

from ingestion import normalize_event

COMBINED_RE = re.compile(r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)')


def parse_apache_log(line: str) -> dict[str, Any]:
    m = COMBINED_RE.match(line.strip())
    if not m:
        return normalize_event({"source_type": "web_server", "message": line.strip()})
    status = int(m.group("status"))
    path = m.group("path")
    size = 0 if m.group("bytes") == "-" else int(m.group("bytes"))
    suspicious_web = any(p in path.lower() for p in ("/wp-login", "/admin", "../", "union+select", "<script", ".env"))
    event_type = "malicious_web_probe" if suspicious_web or status in {401, 403} else "http_request"
    return normalize_event({
        "source_type": "web_server",
        "source_ip": m.group("ip"),
        "destination_port": 443,
        "bytes_transferred": size,
        "event_type": event_type,
        "failed_attempts": 5 if status in {401, 403} else 0,
        "message": f"{m.group('method')} {path} -> HTTP {status}",
    })
