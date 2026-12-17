"""Cloud security event parser."""

from __future__ import annotations

from typing import Any

from ingestion import normalize_event

HIGH_RISK_IAM_EVENTS = {"AttachUserPolicy", "CreateAccessKey", "PutBucketPolicy", "AuthorizeSecurityGroupIngress"}


def parse_cloud_event(record: dict[str, Any]) -> dict[str, Any]:
    event_name = record.get("eventName") or record.get("event_type") or "cloud_event"
    if event_name in HIGH_RISK_IAM_EVENTS:
        mapped = "privilege_escalation"
    elif event_name == "ConsoleLogin" and record.get("errorMessage"):
        mapped = "failed_login"
    else:
        mapped = str(event_name)
    return normalize_event({
        "timestamp": record.get("eventTime") or record.get("timestamp"),
        "source_type": "cloud",
        "source_ip": record.get("sourceIPAddress") or record.get("source_ip"),
        "username": record.get("userName") or record.get("username"),
        "event_type": mapped,
        "message": record.get("message") or f"Cloud event {event_name}",
        **{k: v for k, v in record.items() if k in {"failed_attempts", "distinct_ips_24h", "bytes_transferred"}},
    })
