import React from 'react';
import { AlertItem } from './AlertCard';
import { Badge } from '../UI/Badge';

export const AlertDetails: React.FC<{ alert: AlertItem }> = ({ alert }) => (
  <div className="space-y-4 text-sm">
    <div className="flex items-center justify-between">
      <Badge label={alert.severity} />
      <span className="font-mono text-xs text-slate-400">Risk Score: {alert.risk_score_100}/100</span>
    </div>
    <p className="text-slate-200">{alert.message}</p>
    <div className="grid grid-cols-2 gap-3 rounded-lg bg-slate-950 p-3 text-xs">
      <div><span className="text-slate-500">Category:</span> {alert.category}</div>
      <div><span className="text-slate-500">Source IP:</span> {alert.source_ip || 'N/A'}</div>
      <div><span className="text-slate-500">Username:</span> {alert.username || 'N/A'}</div>
      <div><span className="text-slate-500">Hostname:</span> {alert.hostname || 'N/A'}</div>
    </div>
    {alert.reasons && alert.reasons.length > 0 && (
      <div>
        <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">Detection Reasons</h4>
        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-300">
          {alert.reasons.map((r, i) => <li key={i}>{r}</li>)}
        </ul>
      </div>
    )}
    {alert.mitre_attck?.technique_id && (
      <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-xs text-cyan-200">
        MITRE ATT&amp;CK: {alert.mitre_attck.tactic} ({alert.mitre_attck.tactic_id}) &rarr; {alert.mitre_attck.technique} ({alert.mitre_attck.technique_id})
      </div>
    )}
  </div>
);
