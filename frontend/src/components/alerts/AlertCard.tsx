import React from 'react';
import { Badge } from '../UI/Badge';

export interface AlertItem {
  id: number;
  title: string;
  severity: string;
  category: string;
  risk_score_100: number;
  source_ip?: string | null;
  username?: string | null;
  hostname?: string | null;
  status: string;
  message: string;
  reasons?: string[];
  mitre_attck?: Record<string, string>;
  created_at: string;
}

export const AlertCard: React.FC<{ alert: AlertItem; onSelect?: (a: AlertItem) => void }> = ({ alert, onSelect }) => (
  <div
    onClick={() => onSelect?.(alert)}
    className="cursor-pointer rounded-xl border border-slate-800 bg-slate-900/70 p-4 transition hover:border-cyan-500/50"
  >
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <Badge label={alert.severity} />
        <span className="text-sm font-semibold text-slate-100">{alert.title}</span>
      </div>
      <div className="flex items-center gap-2">
        <span className="text-xs font-mono text-slate-400">Risk {alert.risk_score_100}/100</span>
        <Badge label={alert.status} />
      </div>
    </div>
    <p className="mt-2 text-xs text-slate-400">{alert.message}</p>
    <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-slate-500">
      <span>Category: {alert.category}</span>
      {alert.source_ip && <span>Source IP: {alert.source_ip}</span>}
      {alert.username && <span>User: {alert.username}</span>}
      {alert.mitre_attck?.technique_id && <span>MITRE: {alert.mitre_attck.technique_id}</span>}
    </div>
  </div>
);
