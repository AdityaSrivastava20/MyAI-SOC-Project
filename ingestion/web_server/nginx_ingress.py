"""Nginx ingress log adapter."""

from __future__ import annotations

from typing import Any

from ingestion.web_server.apache_parser import parse_apache_log


def ingest_nginx_logs(lines: list[str]) -> list[dict[str, Any]]:
    results = []
    for line in lines:
        if line.strip():
            ev = parse_apache_log(line)
            ev["source_type"] = "nginx"
            results.append(ev)
    return results
