import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { AttackGraph } from '../../components/charts/AttackGraph';

interface IncidentOption {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
}

interface InvestigationPayload {
  incident_code: string;
  title: string;
  severity: string;
  executive_summary: string;
  timeline: Array<{ step: number; timestamp: string; stage: string; description: string }>;
  relationships: Array<{ source: string; target: string; relation: string }>;
  threat_intelligence: {
    mitre_techniques: Array<{ tactic: string; tactic_id: string; technique: string; technique_id: string; sub_technique_id: string }>;
    ip_intelligence: Array<{ indicator: string; reputation: string; threat_type?: string; country?: string; asn?: string }>;
  };
  rag_sources: Array<{ id: string; title: string; score: number; excerpt: string }>;
  recommendations: string[];
  report: { markdown_report: string };
}

export const Investigation: React.FC = () => {
  const [params] = useSearchParams();
  const [incidents, setIncidents] = useState<IncidentOption[]>([]);
  const [selectedId, setSelectedId] = useState<number>(Number(params.get('incident')) || 0);
  const [question, setQuestion] = useState('What attack chain occurred and which containment actions should we execute?');
  const [result, setResult] = useState<InvestigationPayload | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.get<IncidentOption[]>('/api/incidents/').then((rows) => {
      setIncidents(rows);
      if (!selectedId && rows.length > 0) {
        setSelectedId(rows[0].id);
      }
    }).catch(() => {});
  }, []);

  const runInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    setLoading(true);
    try {
      const res = await api.post<InvestigationPayload>('/api/investigation/run', {
        incident_id: selectedId,
        question,
      });
      setResult(res);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">AI &amp; RAG Security Investigation</h1>

      <Card title="Investigate Incident" subtitle="Combines evidence collection, attack timeline, Threat Intel, MITRE ATT&CK, and RAG SOPs">
        <form onSubmit={runInvestigation} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <select
              value={selectedId}
              onChange={(e) => setSelectedId(Number(e.target.value))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_code} — {inc.title}
                </option>
              ))}
            </select>
            <input
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <Button type="submit" disabled={loading || !selectedId}>
            {loading ? 'Investigating...' : 'Run AI + RAG Investigation'}
          </Button>
        </form>
      </Card>

      {result && (
        <div className="space-y-6">
          <Card title={`${result.incident_code} — Executive Summary`} action={<Badge label={result.severity} />}>
            <p className="text-sm leading-relaxed text-slate-200">{result.executive_summary}</p>
          </Card>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card title="Attack Timeline">
              <div className="space-y-3">
                {result.timeline.map((step) => (
                  <div key={step.step} className="border-l-2 border-cyan-500/60 pl-3">
                    <div className="text-xs font-semibold text-cyan-300">{step.stage}</div>
                    <div className="text-[11px] font-mono text-slate-500">{step.timestamp}</div>
                    <div className="text-xs text-slate-300">{step.description}</div>
                  </div>
                ))}
              </div>
            </Card>

            <Card title="Entity Attack Graph">
              <AttackGraph edges={result.relationships} />
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card title="MITRE ATT&CK & Threat Intelligence">
              <div className="space-y-2 text-xs">
                {result.threat_intelligence.mitre_techniques.map((m, i) => (
                  <div key={i} className="rounded-lg bg-slate-950 p-2.5">
                    <span className="font-mono text-cyan-400">{m.tactic_id} {m.tactic}</span> &rarr;{' '}
                    <span className="font-semibold text-slate-100">{m.technique_id} {m.technique}</span>
                  </div>
                ))}
                {result.threat_intelligence.ip_intelligence.map((ip, i) => (
                  <div key={i} className="flex items-center justify-between rounded-lg bg-slate-950 p-2.5">
                    <span className="font-mono text-slate-200">{ip.indicator} ({ip.country || 'N/A'} / {ip.asn || 'N/A'})</span>
                    <Badge label={ip.reputation.toUpperCase()} />
                  </div>
                ))}
              </div>
            </Card>

            <Card title="RAG Retrieved SOPs & Recommendations">
              <ul className="mb-4 list-disc space-y-1.5 pl-5 text-xs text-slate-200">
                {result.recommendations.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
              <div className="space-y-2">
                {result.rag_sources.map((src) => (
                  <div key={src.id} className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs">
                    <div className="font-semibold text-cyan-300">{src.title} (score {src.score})</div>
                    <p className="mt-1 text-slate-400">{src.excerpt}...</p>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          <Card title="Generated Incident Report (Markdown)">
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-950 p-4 text-xs text-slate-300">
              {result.report.markdown_report}
            </pre>
          </Card>
        </div>
      )}
    </div>
  );
};
