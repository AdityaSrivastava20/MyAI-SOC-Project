import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

interface IncidentItem {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  risk_score_100: number;
  source_ips: string[];
  affected_users: string[];
  investigation_summary: string;
}

export const Incidents: React.FC = () => {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [running, setRunning] = useState(false);

  const load = () => {
    api.get<IncidentItem[]>('/api/incidents/').then(setIncidents).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const runCorrelation = async () => {
    setRunning(true);
    try {
      await api.post('/api/incidents/correlate', {});
      load();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-bold text-white">Correlated Incidents</h1>
        <Button onClick={runCorrelation} disabled={running}>
          {running ? 'Correlating...' : 'Correlate Open Alerts'}
        </Button>
      </div>

      <div className="space-y-4">
        {incidents.map((inc) => (
          <Card
            key={inc.id}
            title={`${inc.incident_code}: ${inc.title}`}
            action={
              <div className="flex items-center gap-2">
                <Badge label={inc.severity} />
                <Badge label={inc.status} />
              </div>
            }
          >
            <p className="text-sm text-slate-300">{inc.investigation_summary}</p>
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
              <div className="flex gap-4">
                <span>Source IPs: {inc.source_ips.join(', ') || 'N/A'}</span>
                <span>Users: {inc.affected_users.join(', ') || 'N/A'}</span>
                <span>Risk: {inc.risk_score_100}/100</span>
              </div>
              <Link to={`/enterprise/investigation?incident=${inc.id}`}>
                <Button size="sm" variant="secondary">Investigate with AI</Button>
              </Link>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
};
