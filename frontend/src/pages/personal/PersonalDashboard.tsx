import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, FileSearch, Link2, ShieldCheck } from 'lucide-react';
import { api } from '../../services/api';
import { useTheme } from '../../theme/ThemeContext';
import { Card } from '../../components/UI/Card';
import { Button } from '../../components/UI/Button';
import { Loading } from '../../components/common/Loading';

interface PersonalSummary {
  security_status: string;
  suspicious_urls: number;
  phishing_messages: number;
  suspicious_files: number;
  account_alerts: number;
  total_scans: number;
}

export const PersonalDashboard: React.FC = () => {
  const [summary, setSummary] = useState<PersonalSummary | null>(null);
  const { theme } = useTheme();

  useEffect(() => {
    api.get<PersonalSummary>('/api/dashboard/summary').then(setSummary).catch(() => {});
  }, []);

  if (!summary) return <Loading />;

  const isProtected = summary.account_alerts === 0;

  return (
    <div className="space-y-6">
      <div
        className="soc-surface relative overflow-hidden rounded-2xl border p-6 shadow-xl backdrop-blur-md"
        style={{
          backgroundImage: `linear-gradient(120deg, var(--soc-surface), var(--soc-accent-soft))`,
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold ${
                isProtected
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
              }`}
            >
              {isProtected ? <ShieldCheck className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
              <span>Security Status: {summary.security_status}</span>
            </div>
            <h1 className="text-2xl font-bold text-white">Personal Security Dashboard</h1>
            <p className="text-sm text-slate-300">Real-time AI protection for your URLs, emails, files, and account logins</p>
          </div>

          <div className="perspective-1200 hidden h-24 w-24 items-center justify-center sm:flex">
            <div className="preserve-3d relative flex h-full w-full items-center justify-center">
              <div className="animate-ring-1 absolute h-24 w-24 rounded-full border" style={{ borderColor: theme.accentHex }} />
              <div className="animate-ring-2 absolute h-18 w-18 rounded-full border" style={{ borderColor: theme.ringColor }} />
              <div
                className="animate-float-3d flex h-12 w-12 items-center justify-center rounded-xl border bg-black/70"
                style={{ borderColor: theme.accentHex, boxShadow: `0 0 24px ${theme.accentHex}55` }}
              >
                <ShieldCheck className="soc-accent-text h-6 w-6" />
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card title="Suspicious URLs"><div className="soc-accent-text text-3xl font-bold">{summary.suspicious_urls}</div></Card>
        <Card title="Phishing Messages"><div className="text-3xl font-bold text-amber-400">{summary.phishing_messages}</div></Card>
        <Card title="Suspicious Files"><div className="text-3xl font-bold text-orange-400">{summary.suspicious_files}</div></Card>
        <Card title="Account Alerts"><div className="text-3xl font-bold text-rose-400">{summary.account_alerts}</div></Card>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card title="URL & Phishing Scanner" subtitle="Inspect suspicious links and email messages using ML + NLP">
          <Link to="/personal/url-scanner">
            <Button>
              <Link2 className="h-4 w-4" />
              <span>Open URL &amp; Phishing Scanner</span>
            </Button>
          </Link>
        </Card>
        <Card title="Static Malware File Scanner" subtitle="Check hashes, entropy, and YARA rules without executing files">
          <Link to="/personal/file-scanner">
            <Button variant="secondary">
              <FileSearch className="h-4 w-4" />
              <span>Open File Scanner</span>
            </Button>
          </Link>
        </Card>
      </div>
    </div>
  );
};
