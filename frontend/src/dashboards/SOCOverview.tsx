import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { Badge } from '../components/UI/Badge';
import { Card } from '../components/UI/Card';

interface ReportRow {
  incident_id: number;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  risk_score_100: number;
  executive_summary: string;
}

export const SOCOverview: React.FC = () => {
  const [reports, setReports] = useState<ReportRow[]>([]);

  useEffect(() => {
    api.get<ReportRow[]>('/api/reports/').then(setReports).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">SOC Console Overview</h1>
        <p className="text-sm text-slate-400">Unified Alert, Incident, Threat Intelligence &amp; Report Center</p>
      </div>
      <div className="space-y-4">
        {reports.map((r) => (
          <Card
            key={r.incident_id}
            title={`${r.incident_code}: ${r.title}`}
            action={<Badge label={r.severity} />}
          >
            <p className="text-sm text-slate-300">{r.executive_summary}</p>
            <div className="mt-2 text-xs text-slate-500">Risk Score: {r.risk_score_100}/100 • Status: {r.status}</div>
          </Card>
        ))}
      </div>
    </div>
  );
};
