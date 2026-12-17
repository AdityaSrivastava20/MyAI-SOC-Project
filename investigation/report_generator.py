"""Structured Incident Report generator."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def generate_incident_report(investigation_result: dict[str, Any]) -> dict[str, Any]:
    """Format an investigation payload into a structured JSON + Markdown incident report."""
    code = investigation_result["incident_code"]
    severity = investigation_result["severity"]
    timeline = investigation_result["timeline"]
    mitre = investigation_result["threat_intelligence"]["mitre_techniques"]
    ips = investigation_result["threat_intelligence"]["ip_intelligence"]
    recommendations = investigation_result["recommendations"]

    timeline_md = "\n".join(
        f"- **{step['timestamp']}** | `{step['stage']}` — {step['description']}"
        for step in timeline
    )
    mitre_md = "\n".join(
        f"- **{m['tactic_id']} {m['tactic']}** -> `{m['technique_id']}` {m['technique']} ({m['sub_technique_id']})"
        for m in mitre
    )
    ioc_md = "\n".join(
        f"- IP `{ip['indicator']}`: reputation={ip['reputation']}, country={ip.get('country', 'N/A')}, asn={ip.get('asn', 'N/A')}"
        for ip in ips
    ) or "- No external IP indicators"
    rec_md = "\n".join(f"{i}. {r}" for i, r in enumerate(recommendations, start=1))

    markdown = f"""# Incident Report: {code}
**Severity:** {severity}
**Generated At:** {datetime.now(timezone.utc).isoformat()}

## Executive Summary
{investigation_result['executive_summary']}

## Attack Timeline
{timeline_md}

## Threat Intelligence & IOCs
{ioc_md}

## MITRE ATT&CK Mapping
{mitre_md}

## Grounded Remediation Playbook
{rec_md}
"""

    return {
        "incident_code": code,
        "severity": severity,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "executive_summary": investigation_result["executive_summary"],
        "recommendations": recommendations,
        "markdown_report": markdown.strip(),
    }
