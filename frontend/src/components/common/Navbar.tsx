import React from 'react';
import { LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { Badge } from '../UI/Badge';
import { Button } from '../UI/Button';
import { ThemeSwitcher } from './ThemeSwitcher';

export const Navbar: React.FC = () => {
  const { user, logout } = useAuth();
  return (
    <header
      className="sticky top-0 z-30 flex h-14 items-center justify-between border-b px-6 backdrop-blur-xl"
      style={{ backgroundColor: 'rgba(7, 5, 16, 0.78)', borderColor: 'var(--soc-border)' }}
    >
      <div className="flex items-center gap-3">
        <div
          className="flex h-8 w-8 items-center justify-center rounded-lg border"
          style={{
            borderColor: 'var(--soc-border)',
            backgroundColor: 'var(--soc-accent-soft)',
            boxShadow: '0 0 18px var(--soc-accent-glow)',
          }}
        >
          <ShieldCheck className="soc-accent-text h-4 w-4" />
        </div>
        <span className="text-base font-bold tracking-tight text-white">AI-SOC</span>
        <span className="hidden text-xs text-slate-400 sm:inline">Detect • Correlate • Investigate • Protect</span>
      </div>
      <div className="flex items-center gap-3">
        <ThemeSwitcher />
        {user && (
          <>
            <div className="hidden text-right sm:block">
              <div className="text-xs font-medium text-slate-200">{user.full_name}</div>
              <div className="text-[11px] text-slate-400">{user.email}</div>
            </div>
            <Badge label={user.role} />
            <Button variant="ghost" size="sm" onClick={logout}>
              <LogOut className="h-4 w-4" />
              <span className="hidden sm:inline">Sign out</span>
            </Button>
          </>
        )}
      </div>
    </header>
  );
};
