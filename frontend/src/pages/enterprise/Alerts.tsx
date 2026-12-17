import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { AlertCard, AlertItem } from '../../components/alerts/AlertCard';
import { AlertDetails } from '../../components/alerts/AlertDetails';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { Modal } from '../../components/UI/Modal';

export const Alerts: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [selected, setSelected] = useState<AlertItem | null>(null);
  const [simulating, setSimulating] = useState(false);

  const load = () => {
    api.get<AlertItem[]>('/api/alerts/').then(setAlerts).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const simulateBruteForce = async () => {
    setSimulating(true);
    try {
      await api.post('/api/alerts/ingest', {
        source_type: 'linux_auth',
        source_ip: '185.220.101.45',
        destination_ip: '10.0.1.15',
        destination_port: 22,
        username: 'root',
        hostname: 'prod-auth-01',
        event_type: 'failed_login',
        failed_attempts: 37,
        distinct_ips_24h: 6,
        bytes_transferred: 185000,
        message: 'Failed password for root from 185.220.101.45 (37 attempts)',
      });
      load();
    } finally {
      setSimulating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-bold text-white">Security Alerts</h1>
        <Button onClick={simulateBruteForce} disabled={simulating}>
          {simulating ? 'Ingesting...' : 'Ingest Simulated Attack Event'}
        </Button>
      </div>

      <Card>
        <div className="space-y-3">
          {alerts.map((a) => <AlertCard key={a.id} alert={a} onSelect={setSelected} />)}
        </div>
      </Card>

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.title || 'Alert'}>
        {selected && <AlertDetails alert={selected} />}
      </Modal>
    </div>
  );
};
