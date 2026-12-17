import React, { useEffect, useState } from 'react';
import { api } from '../../services/api';
import { UserProfile } from '../../services/auth';
import { Badge } from '../../components/UI/Badge';
import { Card } from '../../components/UI/Card';

export const Users: React.FC = () => {
  const [users, setUsers] = useState<UserProfile[]>([]);

  useEffect(() => {
    api.get<UserProfile[]>('/api/users/').then(setUsers).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Tenant Users &amp; RBAC</h1>
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Email</th>
                <th className="py-2 pr-4">Role</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-4 font-medium text-slate-100">{u.full_name}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">{u.email}</td>
                  <td className="py-2.5 pr-4"><Badge label={u.role} /></td>
                  <td className="py-2.5"><Badge label={u.is_active ? 'CLEAN' : 'HIGH'} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
};
