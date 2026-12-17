import React from 'react';
import { Bell, X } from 'lucide-react';
import { LiveAlertMessage } from '../../services/websocket';

export const NotificationPopup: React.FC<{ item: LiveAlertMessage | null; onDismiss: () => void }> = ({
  item,
  onDismiss,
}) => {
  if (!item) return null;
  return (
    <div className="fixed bottom-5 right-5 z-50 w-80 rounded-xl border border-cyan-500/40 bg-slate-900 p-4 shadow-2xl">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 text-cyan-400">
          <Bell className="h-4 w-4" />
          <span className="text-xs font-semibold uppercase">{item.severity} Alert</span>
        </div>
        <button onClick={onDismiss} className="text-slate-400 hover:text-white">
          <X className="h-4 w-4" />
        </button>
      </div>
      <p className="mt-1.5 text-sm font-semibold text-slate-100">{item.title}</p>
      <p className="mt-0.5 text-xs text-slate-400">{item.message}</p>
    </div>
  );
};
