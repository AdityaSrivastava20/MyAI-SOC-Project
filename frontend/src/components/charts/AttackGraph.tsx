import React from 'react';
import { ArrowRight } from 'lucide-react';

interface GraphEdge {
  source: string;
  target: string;
  relation: string;
}

export const AttackGraph: React.FC<{ edges: GraphEdge[] }> = ({ edges }) => {
  if (!edges.length) {
    return <p className="text-xs text-slate-400">No correlated attack relationships available.</p>;
  }
  return (
    <div className="space-y-2">
      {edges.map((e, i) => (
        <div
          key={`${e.source}-${e.target}-${i}`}
          className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
        >
          <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-rose-300">{e.source}</span>
          <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
          <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-medium text-cyan-300">{e.relation}</span>
          <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-200">{e.target}</span>
        </div>
      ))}
    </div>
  );
};
