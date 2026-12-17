import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { Card } from '../../components/UI/Card';
import { Badge } from '../../components/UI/Badge';

interface Org {
  id: number;
  name: string;
  slug: string;
  plan_tier: string;
  security_policy: Record<string, unknown>;
}

export const OrganizationSettings: React.FC = () => {
  const [orgs, setOrgs] = useState<Org[]>([]);

  useEffect(() => {
    api.get<Org[]>('/api/organizations/').then(setOrgs).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Organization &amp; Tenant Settings</h1>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {orgs.map((org) => (
          <Card key={org.id} title={org.name} subtitle={`Tenant slug: ${org.slug}`} action={<Badge label={org.plan_tier} />}>
            <pre className="rounded-lg bg-slate-950 p-3 text-xs text-slate-300">
              {JSON.stringify(org.security_policy, null, 2)}
            </pre>
          </Card>
        ))}
      </div>
    </div>
  );
};
