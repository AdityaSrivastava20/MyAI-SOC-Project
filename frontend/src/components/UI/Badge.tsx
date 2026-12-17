import React from 'react';

interface BadgeProps {
  label: string;
  tone?: 'critical' | 'high' | 'medium' | 'low' | 'normal' | 'info';
}

const TONE_MAP: Record<string, string> = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  MALICIOUS: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  PHISHING: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  HIGH: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  SUSPICIOUS: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  LOW: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  SAFE: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  CLEAN: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  LEGITIMATE: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  NORMAL: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  OPEN: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  RESOLVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
};

export const Badge: React.FC<BadgeProps> = ({ label, tone }) => {
  const upper = label.toUpperCase();
  const cls =
    TONE_MAP[upper] ||
    (tone === 'critical'
      ? TONE_MAP.CRITICAL
      : tone === 'high'
      ? TONE_MAP.HIGH
      : tone === 'medium'
      ? TONE_MAP.MEDIUM
      : tone === 'normal'
      ? TONE_MAP.NORMAL
      : 'bg-slate-800 text-slate-300 border-slate-700');

  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${cls}`}>
      {label}
    </span>
  );
};
