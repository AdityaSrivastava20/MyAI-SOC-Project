"""AWS CloudTrail adapter."""

from __future__ import annotations

from typing import Any

from ingestion.cloud.cloud_parser import parse_cloud_event


def ingest_cloudtrail_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [parse_cloud_event(r) for r in records]
