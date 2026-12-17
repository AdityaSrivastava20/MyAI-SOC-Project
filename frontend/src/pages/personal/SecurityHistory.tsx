import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Card } from '../../components/UI/Card';

interface ScanHistoryRow {
  id: number;
  scan_type: string;
  target: string;
  classification: string;
  risk_score_100: number;
  created_at: string;
}

export const SecurityHistory: React.FC = () => {
  const [rows, setRows] = useState<ScanHistoryRow[]>([]);

  useEffect(() => {
    api.get<ScanHistoryRow[]>('/api/scanners/history').then(setRows).catch(() => {});
  }, []);

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-white">Security Scan History</h1>
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Target</th>
                <th className="py-2 pr-4">Classification</th>
                <th className="py-2 pr-4">Risk Score</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 pr-4 uppercase text-cyan-300">{r.scan_type}</td>
                  <td className="max-w-xs truncate py-2.5 pr-4 font-mono text-slate-200">{r.target}</td>
                  <td className="py-2.5 pr-4"><Badge label={r.classification} /></td>
                  <td className="py-2.5 pr-4 font-mono">{r.risk_score_100}/100</td>
                  <td className="py-2.5 text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
};
