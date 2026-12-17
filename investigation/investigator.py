"""AI-assisted Incident Investigator combining evidence, timeline, TI, RAG, and optional LLM."""

from __future__ import annotations

import os
from typing import Any

import httpx

from investigation.correlation.relationships import extract_relationships
from investigation.evidence.collector import collect_incident_evidence
from investigation.evidence_analyzer import analyze_evidence
from investigation.report_generator import generate_incident_report
from investigation.timeline.builder import build_attack_timeline
from rag.retrieval.search_engine import RAGSearchEngine


class IncidentInvestigator:
    """Orchestrate evidence-grounded incident investigation and report generation."""

    def __init__(self) -> None:
        self.rag = RAGSearchEngine()

    def _build_recommendations(self, timeline: list[dict[str, Any]], rag_chunks: list[dict[str, Any]]) -> list[str]:
        recs: list[str] = []
        stages_blob = " ".join(step["stage"].lower() for step in timeline)
        if "brute force" in stages_blob or "credential" in stages_blob:
            recs.append("Block attacking source IP(s) at the perimeter firewall and rotate compromised user credentials.")
        if "execution" in stages_blob or "suspicious command" in stages_blob:
            recs.append("Isolate affected host, inspect running processes/cron persistence, and audit downloaded scripts.")
        if "privilege escalation" in stages_blob:
            recs.append("Revoke recently attached administrative IAM policies/roles and enforce hardware MFA.")
        if "phishing" in stages_blob:
            recs.append("Quarantine phishing emails across all mailboxes and sinkhole malicious URLs/domains.")
        for ch in rag_chunks:
            title = ch.get("metadata", {}).get("title", "SOP Playbook")
            recs.append(f"Follow {title} containment and verification checklist.")
        return list(dict.fromkeys(recs))[:6]

    def _call_optional_llm(self, prompt: str) -> str | None:
        api_key = os.getenv("LLM_API_KEY", "").strip()
        if not api_key:
            return None
        base_url = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        model = os.getenv("LLM_MODEL", "gpt-4o-mini")
        try:
            resp = httpx.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": "You are a factual cybersecurity SOC analyst. Cite only observed facts."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                },
                timeout=12.0,
            )
            if resp.status_code == 200:
                return resp.json()["choices"][0]["message"]["content"]
        except Exception:
            return None
        return None

    def investigate(
        self,
        incident_code: str,
        title: str,
        severity: str,
        alerts: list[dict[str, Any]],
        analyst_question: str = "",
    ) -> dict[str, Any]:
        store = collect_incident_evidence(alerts)
        evidence = store.all()
        entities = store.entities()
        timeline = build_attack_timeline(evidence)
        relationships = extract_relationships(evidence)
        ti = analyze_evidence(evidence)

        query_text = f"{title} {analyst_question} " + " ".join(t["technique"] for t in ti["mitre_techniques"])
        rag_result = self.rag.retrieve(query_text.strip(), top_k=3)
        recommendations = self._build_recommendations(timeline, rag_result["chunks"])

        malicious_ips = [ip["indicator"] for ip in ti["ip_intelligence"] if ip.get("reputation") == "malicious"]
        summary = (
            f"Incident {incident_code} ({severity}) involves {len(evidence)} correlated security event(s) "
            f"affecting user(s) {', '.join(entities['users']) or 'N/A'} on host(s) {', '.join(entities['hosts']) or 'N/A'}. "
            f"Observed stages progress from {timeline[0]['stage'] if timeline else 'initial activity'} "
            f"to {timeline[-1]['stage'] if timeline else 'latest event'}. "
            f"Malicious threat-intel IP matches: {', '.join(malicious_ips) or 'None'}."
        )

        llm_prompt = (
            f"Incident: {incident_code} ({severity}) - {title}\n"
            f"Question: {analyst_question or 'Provide grounded triage summary.'}\n"
            f"Evidence Summary: {summary}\n\nRetrieved SOP Context:\n{rag_result['context']}"
        )
        llm_narrative = self._call_optional_llm(llm_prompt)
        narrative = llm_narrative or summary

        result = {
            "incident_code": incident_code,
            "title": title,
            "severity": severity,
            "entities": entities,
            "timeline": timeline,
            "relationships": relationships,
            "threat_intelligence": ti,
            "rag_sources": [
                {
                    "id": c["id"],
                    "title": c["metadata"].get("title", "SOP"),
                    "score": c.get("rerank_score", c.get("score", 0.0)),
                    "excerpt": c["text"][:280],
                }
                for c in rag_result["chunks"]
            ],
            "executive_summary": narrative,
            "recommendations": recommendations,
            "grounded": True,
        }
        result["report"] = generate_incident_report(result)
        return result


_DEFAULT_INVESTIGATOR: IncidentInvestigator | None = None


def investigate_incident(
    incident_code: str,
    title: str,
    severity: str,
    alerts: list[dict[str, Any]],
    analyst_question: str = "",
) -> dict[str, Any]:
    global _DEFAULT_INVESTIGATOR
    if _DEFAULT_INVESTIGATOR is None:
        _DEFAULT_INVESTIGATOR = IncidentInvestigator()
    return _DEFAULT_INVESTIGATOR.investigate(
        incident_code=incident_code,
        title=title,
        severity=severity,
        alerts=alerts,
        analyst_question=analyst_question,
    )
