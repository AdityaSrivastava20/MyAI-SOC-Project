import React from 'react';
import { AlertTriangle, CheckCircle2, Info } from 'lucide-react';

interface AlertBannerProps {
  variant?: 'error' | 'success' | 'info' | 'warning';
  message: string;
}

export const Alert: React.FC<AlertBannerProps> = ({ variant = 'info', message }) => {
  const styles = {
    error: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    warning: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    success: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    info: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
  };
  const Icon = variant === 'success' ? CheckCircle2 : variant === 'info' ? Info : AlertTriangle;
  return (
    <div className={`flex items-center gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm ${styles[variant]}`}>
      <Icon className="h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
};
