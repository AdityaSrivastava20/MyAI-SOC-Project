import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { AlertCard, AlertItem } from '../../components/alerts/AlertCard';
import { AlertDetails } from '../../components/alerts/AlertDetails';
import { Modal } from '../../components/UI/Modal';

export const SecurityAlerts: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [selected, setSelected] = useState<AlertItem | null>(null);

  useEffect(() => {
    api.get<AlertItem[]>('/api/alerts/').then(setAlerts).catch(() => {});
  }, []);

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-white">Personal Security Alerts</h1>
      {alerts.length === 0 ? (
        <p className="text-sm text-slate-400">No personal alerts detected.</p>
      ) : (
        <div className="space-y-3">
          {alerts.map((a) => <AlertCard key={a.id} alert={a} onSelect={setSelected} />)}
        </div>
      )}
      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.title || 'Alert Details'}>
        {selected && <AlertDetails alert={selected} />}
      </Modal>
    </div>
  );
};
