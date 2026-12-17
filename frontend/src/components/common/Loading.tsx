import React from 'react';

export const Loading: React.FC<{ label?: string }> = ({ label = 'Loading AI-SOC...' }) => (
  <div className="flex min-h-[200px] items-center justify-center gap-3 text-sm text-slate-400">
    <div className="h-5 w-5 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" />
    <span>{label}</span>
  </div>
);
