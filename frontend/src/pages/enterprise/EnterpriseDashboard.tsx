import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert, Sparkles } from 'lucide-react';
import { api } from '../../services/api';
import { useTheme } from '../../theme/ThemeContext';
import { Card } from '../../components/UI/Card';
import { AlertChart } from '../../components/charts/AlertChart';
import { AlertCard, AlertItem } from '../../components/alerts/AlertCard';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Loading } from '../../components/common/Loading';

interface EnterpriseSummary {
  security_events: number;
  active_alerts: number;
  high_risk_alerts: number;
  critical_incidents: number;
  total_incidents: number;
  monitored_devices: number;
}

interface IncidentRow {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
  risk_score_100: number;
  status: string;
}

export const EnterpriseDashboard: React.FC = () => {
  const [summary, setSummary] = useState<EnterpriseSummary | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const { theme } = useTheme();

  useEffect(() => {
    Promise.all([
      api.get<EnterpriseSummary>('/api/dashboard/summary'),
      api.get<AlertItem[]>('/api/alerts/?limit=20'),
      api.get<IncidentRow[]>('/api/incidents/'),
    ])
      .then(([s, a, i]) => {
        setSummary(s);
        setAlerts(a);
        setIncidents(i);
      })
      .catch(() => {});
  }, []);

  if (!summary) return <Loading />;

  return (
    <div className="space-y-6">
      <div
        className="soc-surface relative overflow-hidden rounded-2xl border p-6 shadow-xl backdrop-blur-md"
        style={{
          backgroundImage: `linear-gradient(120deg, var(--soc-surface), var(--soc-accent-soft))`,
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div
              className="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold text-white"
              style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)' }}
            >
              <Sparkles className="soc-accent-text h-3.5 w-3.5" />
              <span>AI-SOC Enterprise Command</span>
            </div>
            <h1 className="text-2xl font-bold text-white">Enterprise Security Dashboard</h1>
            <p className="text-sm text-slate-300">Multi-tenant telemetry, correlated incidents, MITRE ATT&amp;CK &amp; RAG triage</p>
          </div>

          <div className="flex items-center gap-5">
            <Link to="/enterprise/investigation">
              <Button size="sm">Open AI Investigation</Button>
            </Link>
            <div className="perspective-1200 hidden h-24 w-24 items-center justify-center sm:flex">
              <div className="preserve-3d relative flex h-full w-full items-center justify-center">
                <div className="animate-ring-1 absolute h-24 w-24 rounded-full border" style={{ borderColor: theme.accentHex }} />
                <div className="animate-ring-2 absolute h-18 w-18 rounded-full border" style={{ borderColor: theme.ringColor }} />
                <div
                  className="animate-float-3d flex h-12 w-12 items-center justify-center rounded-xl border bg-black/70"
                  style={{ borderColor: theme.accentHex, boxShadow: `0 0 24px ${theme.accentHex}55` }}
                >
                  <ShieldAlert className="soc-accent-text h-6 w-6" />
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card title="Security Events"><div className="soc-accent-text text-3xl font-bold">{summary.security_events.toLocaleString()}</div></Card>
        <Card title="Active Alerts"><div className="text-3xl font-bold text-amber-400">{summary.active_alerts}</div></Card>
        <Card title="High Risk Alerts"><div className="text-3xl font-bold text-orange-400">{summary.high_risk_alerts}</div></Card>
        <Card title="Critical Incidents"><div className="text-3xl font-bold text-rose-400">{summary.critical_incidents}</div></Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card title="Alert Severity Distribution">
          <AlertChart alerts={alerts} />
        </Card>
        <Card title="Correlated Incidents">
          <div className="space-y-2.5">
            {incidents.map((inc) => (
              <div key={inc.id} className="flex items-center justify-between rounded-xl border border-white/10 bg-black/40 p-3">
                <div>
                  <div className="soc-accent-text font-mono text-xs">{inc.incident_code}</div>
                  <div className="text-sm font-medium text-slate-100">{inc.title}</div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge label={inc.severity} />
                  <span className="font-mono text-xs text-slate-400">{inc.risk_score_100}</span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card title="Recent Security Alerts">
        <div className="space-y-3">
          {alerts.slice(0, 5).map((a) => <AlertCard key={a.id} alert={a} />)}
        </div>
      </Card>
    </div>
  );
};
