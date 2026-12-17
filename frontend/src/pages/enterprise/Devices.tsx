import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Card } from '../../components/UI/Card';

interface DeviceRow {
  id: number;
  hostname: string;
  ip_address: string;
  os_type: string;
  status: string;
  risk_score: number;
}

export const Devices: React.FC = () => {
  const [devices, setDevices] = useState<DeviceRow[]>([]);

  useEffect(() => {
    api.get<DeviceRow[]>('/api/devices/').then(setDevices).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Monitored Devices &amp; Servers</h1>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {devices.map((d) => (
          <Card key={d.id} title={d.hostname} subtitle={d.os_type} action={<Badge label={d.status === 'at_risk' ? 'HIGH' : 'SAFE'} />}>
            <div className="space-y-1 text-xs text-slate-300">
              <div>IP Address: <span className="font-mono text-cyan-300">{d.ip_address}</span></div>
              <div>Risk Score: <span className="font-mono">{d.risk_score}/100</span></div>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
};
