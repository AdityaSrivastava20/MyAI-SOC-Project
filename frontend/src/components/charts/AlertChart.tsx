import React from 'react';

interface SeverityBucket {
  label: string;
  count: number;
  barClass: string;
}

export const AlertChart: React.FC<{ alerts: Array<{ severity: string }> }> = ({ alerts }) => {
  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, NORMAL: 0 };
  for (const a of alerts) {
    const k = (a.severity || 'MEDIUM').toUpperCase();
    counts[k] = (counts[k] || 0) + 1;
  }
  const maxVal = Math.max(1, ...Object.values(counts));
  const buckets: SeverityBucket[] = [
    { label: 'CRITICAL', count: counts.CRITICAL, barClass: 'bg-rose-500' },
    { label: 'HIGH', count: counts.HIGH, barClass: 'bg-orange-500' },
    { label: 'MEDIUM', count: counts.MEDIUM, barClass: 'bg-amber-400' },
    { label: 'LOW', count: counts.LOW, barClass: 'bg-sky-400' },
    { label: 'NORMAL', count: counts.NORMAL, barClass: 'bg-emerald-400' },
  ];

  return (
    <div className="space-y-2.5">
      {buckets.map((b) => (
        <div key={b.label} className="flex items-center gap-3 text-xs">
          <span className="w-20 font-medium text-slate-400">{b.label}</span>
          <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full rounded-full ${b.barClass} transition-all duration-300`}
              style={{ width: `${Math.round((b.count / maxVal) * 100)}%` }}
            />
          </div>
          <span className="w-8 text-right font-semibold text-slate-200">{b.count}</span>
        </div>
      ))}
    </div>
  );
};
