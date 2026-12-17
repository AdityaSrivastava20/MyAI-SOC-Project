import React from 'react';

interface RiskChartProps {
  score: number;
  label?: string;
}

export const RiskChart: React.FC<RiskChartProps> = ({ score, label = 'Risk Score' }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const color =
    clamped >= 70
      ? 'text-rose-400 stroke-rose-500 drop-shadow-[0_0_10px_rgba(244,63,94,0.55)]'
      : clamped >= 40
      ? 'text-amber-400 stroke-amber-500 drop-shadow-[0_0_10px_rgba(245,158,11,0.5)]'
      : 'text-emerald-400 stroke-emerald-500 drop-shadow-[0_0_10px_rgba(16,185,129,0.5)]';
  const radius = 44;
  const circ = 2 * Math.PI * radius;
  const offset = circ - (clamped / 100) * circ;

  return (
    <div className="perspective-1200 flex flex-col items-center justify-center">
      <div className="relative h-28 w-28 rounded-full bg-slate-950/80 p-1 shadow-[inset_0_4px_12px_rgba(0,0,0,0.8),0_10px_24px_rgba(0,0,0,0.45)]">
        <svg className="h-full w-full -rotate-90" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r={radius} className="fill-none stroke-slate-800" strokeWidth="9" />
          <circle
            cx="50"
            cy="50"
            r={radius}
            className={`fill-none transition-all duration-500 ${color}`}
            strokeWidth="9"
            strokeDasharray={circ}
            strokeDashoffset={offset}
            strokeLinecap="round"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-2xl font-bold ${color.split(' ')[0]}`}>{clamped}</span>
          <span className="text-[10px] uppercase tracking-wider text-slate-400">/ 100</span>
        </div>
      </div>
      <span className="mt-1.5 text-xs font-medium text-slate-400">{label}</span>
    </div>
  );
};
