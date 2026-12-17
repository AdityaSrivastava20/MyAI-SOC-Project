import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Building2,
  FileSearch,
  History,
  LayoutDashboard,
  Link2,
  SearchCode,
  Server,
  ShieldAlert,
  Users as UsersIcon,
} from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';

export const Sidebar: React.FC = () => {
  const { user } = useAuth();
  if (!user) return null;

  const isPersonal = user.role === 'INDIVIDUAL_USER' || user.role === 'EMPLOYEE';
  const isAdmin = user.role === 'SUPER_ADMIN' || user.role === 'ORGANIZATION_ADMIN';

  const personalLinks = [
    { to: '/personal', label: 'Personal Dashboard', icon: LayoutDashboard },
    { to: '/personal/url-scanner', label: 'URL & Phishing Scanner', icon: Link2 },
    { to: '/personal/file-scanner', label: 'Malware File Scanner', icon: FileSearch },
    { to: '/personal/alerts', label: 'Security Alerts', icon: AlertTriangle },
    { to: '/personal/history', label: 'Scan History', icon: History },
  ];

  const enterpriseLinks = [
    { to: '/enterprise', label: 'Enterprise Dashboard', icon: LayoutDashboard },
    { to: '/soc', label: 'SOC Console', icon: Activity },
    { to: '/enterprise/alerts', label: 'Alerts', icon: AlertTriangle },
    { to: '/enterprise/incidents', label: 'Incidents', icon: ShieldAlert },
    { to: '/enterprise/investigation', label: 'AI Investigation', icon: SearchCode },
    { to: '/enterprise/devices', label: 'Devices', icon: Server },
    ...(isAdmin
      ? [
          { to: '/enterprise/users', label: 'Users', icon: UsersIcon },
          { to: '/enterprise/settings', label: 'Organization Settings', icon: Building2 },
        ]
      : []),
    { to: '/personal/url-scanner', label: 'URL & Phishing Scanner', icon: Link2 },
    { to: '/personal/file-scanner', label: 'File Scanner', icon: FileSearch },
  ];

  const links = isPersonal ? personalLinks : enterpriseLinks;

  return (
    <aside
      className="relative z-20 w-60 shrink-0 border-r p-4 backdrop-blur-xl"
      style={{ backgroundColor: 'rgba(7, 5, 16, 0.65)', borderColor: 'var(--soc-border)' }}
    >
      <div className="mb-3 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        {isPersonal ? 'Personal Protection' : 'Enterprise SOC'}
      </div>
      <nav className="space-y-1">
        {links.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end
              style={({ isActive }) =>
                isActive
                  ? {
                      backgroundColor: 'var(--soc-accent-soft)',
                      borderColor: 'var(--soc-border)',
                      color: '#ffffff',
                      boxShadow: '0 6px 18px var(--soc-accent-glow)',
                    }
                  : undefined
              }
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-sm transition ${
                  isActive
                    ? 'font-semibold'
                    : 'border-transparent text-slate-400 hover:bg-white/5 hover:text-slate-100'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}
      </nav>
    </aside>
  );
};
