import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  Cpu,
  Eye,
  EyeOff,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
  User,
  Zap,
} from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { useTheme } from '../../theme/ThemeContext';
import { Alert } from '../../components/UI/Alert';
import { ThemeSwitcher } from '../../components/common/ThemeSwitcher';
import { Cyber3DScene } from '../../components/visuals/Cyber3DScene';

const DEMO_ACCOUNTS = [
  { label: 'SOC Analyst', scope: 'Enterprise SOC', email: 'analyst@acme-corp.local', pass: 'Analyst@12345', icon: ShieldAlert },
  { label: 'Org Admin', scope: 'Acme Corp', email: 'orgadmin@acme-corp.local', pass: 'Admin@12345', icon: Building2 },
  { label: 'Personal User', scope: 'Personal Guard', email: 'alex.user@personal.local', pass: 'User@12345', icon: User },
  { label: 'Super Admin', scope: 'Root Control', email: 'superadmin@aisoc.local', pass: 'Admin@12345', icon: Cpu },
];

export const Login: React.FC = () => {
  const { login } = useAuth();
  const { theme } = useTheme();
  const navigate = useNavigate();
  const [email, setEmail] = useState('analyst@acme-corp.local');
  const [password, setPassword] = useState('Analyst@12345');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [tilt, setTilt] = useState({ rx: 0, ry: 0, gx: 50, gy: 50 });

  const handleCardMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    setTilt({
      rx: (0.5 - py) * 12,
      ry: (px - 0.5) * 14,
      gx: px * 100,
      gy: py * 100,
    });
  };

  const resetTilt = () => setTilt({ rx: 0, ry: 0, gx: 50, gy: 50 });

  const performLogin = async (targetEmail: string, targetPassword: string) => {
    setError('');
    setSubmitting(true);
    try {
      const user = await login(targetEmail, targetPassword);
      const isPersonal = user.role === 'INDIVIDUAL_USER' || user.role === 'EMPLOYEE';
      navigate(isPersonal ? '/personal' : '/enterprise');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await performLogin(email, password);
  };

  return (
    <div className="relative min-h-screen overflow-hidden text-slate-100" style={{ backgroundColor: 'var(--soc-bg)' }}>
      <Cyber3DScene />

      <div
        className="pointer-events-none fixed inset-0 z-[1]"
        style={{ background: 'radial-gradient(circle at center, transparent 25%, rgba(5, 3, 12, 0.86) 100%)' }}
      />

      {/* Top right Theme Switcher */}
      <div className="relative z-20 mx-auto flex max-w-7xl items-center justify-between px-6 pt-5">
        <span className="text-xs font-semibold tracking-wider text-slate-400 uppercase">AI-SOC Platform</span>
        <ThemeSwitcher />
      </div>

      <div className="relative z-10 mx-auto grid min-h-[calc(100vh-3.5rem)] max-w-7xl grid-cols-1 items-center gap-10 px-6 py-8 lg:grid-cols-12">
        {/* LEFT: 3D Gyroscope Core */}
        <div className="flex flex-col items-center text-center lg:col-span-7 lg:items-start lg:text-left">
          <div className="perspective-1200 relative mb-8 flex h-44 w-44 items-center justify-center sm:h-52 sm:w-52">
            <div className="preserve-3d relative flex h-full w-full items-center justify-center">
              <div
                className="animate-ring-1 absolute h-44 w-44 rounded-full border-2 sm:h-52 sm:w-52"
                style={{ borderColor: theme.accentHex, boxShadow: `0 0 28px ${theme.accentHex}55` }}
              />
              <div
                className="animate-ring-2 absolute h-36 w-36 rounded-full border-2 sm:h-44 sm:w-44"
                style={{ borderColor: theme.ringColor }}
              />
              <div className="animate-ring-3 absolute h-28 w-28 rounded-full border border-white/30 sm:h-36 sm:w-36" />

              <div
                className="animate-float-3d flex h-20 w-20 items-center justify-center rounded-2xl border backdrop-blur-md"
                style={{
                  borderColor: theme.accentHex,
                  backgroundColor: 'var(--soc-surface)',
                  boxShadow: `0 0 42px ${theme.accentHex}66`,
                }}
              >
                <ShieldCheck className="soc-accent-text h-10 w-10" />
              </div>
            </div>
          </div>

          <div
            className="inline-flex items-center gap-2 rounded-full border px-3.5 py-1 text-xs font-medium backdrop-blur"
            style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)', color: '#f4f4f5' }}
          >
            <span className="h-2 w-2 animate-ping rounded-full" style={{ backgroundColor: theme.accentHex }} />
            3D Real-Time AI Defense Matrix • {theme.label}
          </div>

          <h1 className="mt-4 text-4xl font-extrabold tracking-tight text-white sm:text-5xl">
            AI-SOC{' '}
            <span
              className="bg-clip-text text-transparent"
              style={{ backgroundImage: `linear-gradient(90deg, ${theme.accentHex}, var(--soc-accent-2))` }}
            >
              Cyber Shield
            </span>
          </h1>

          <p className="mt-3 max-w-xl text-sm leading-relaxed text-slate-300 sm:text-base">
            Move your cursor to steer the 3D defense sphere. AI-SOC inspects websites, files, Gmail phishing, and
            enterprise logs in real time with MITRE ATT&amp;CK &amp; RAG investigation.
          </p>

          <div className="mt-6 flex flex-wrap justify-center gap-3 text-xs lg:justify-start">
            <div className="soc-surface rounded-xl border px-3.5 py-2 backdrop-blur">
              <span className="soc-accent-text font-bold">URL &amp; Phishing AI</span>
              <span className="ml-2 text-slate-400">ML + NLP</span>
            </div>
            <div className="soc-surface rounded-xl border px-3.5 py-2 backdrop-blur">
              <span className="soc-accent-2-text font-bold">Graph Correlation</span>
              <span className="ml-2 text-slate-400">Auto Incidents</span>
            </div>
            <div className="soc-surface rounded-xl border px-3.5 py-2 backdrop-blur">
              <span className="font-bold text-white">Chrome Extension</span>
              <span className="ml-2 text-slate-400">Role-Aware Popups</span>
            </div>
          </div>
        </div>

        {/* RIGHT: 3D-Tilting Glass Console */}
        <div className="perspective-1200 lg:col-span-5">
          <div
            onMouseMove={handleCardMouseMove}
            onMouseLeave={resetTilt}
            style={{
              transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg)`,
              transition: tilt.rx === 0 && tilt.ry === 0 ? 'transform 0.45s ease-out' : 'transform 0.08s linear',
              backgroundColor: 'var(--soc-surface)',
              borderColor: 'var(--soc-border)',
            }}
            className="preserve-3d relative overflow-hidden rounded-2xl border p-6 shadow-[0_25px_70px_rgba(0,0,0,0.75)] backdrop-blur-xl sm:p-7"
          >
            <div
              className="pointer-events-none absolute inset-0 opacity-35"
              style={{
                background: `radial-gradient(circle at ${tilt.gx}% ${tilt.gy}%, ${theme.accentHex}44, transparent 60%)`,
              }}
            />
            <div
              className="absolute inset-x-0 top-0 h-1"
              style={{ background: `linear-gradient(90deg, ${theme.accentHex}, var(--soc-accent-2))` }}
            />

            <div className="relative z-10">
              <div className="mb-5">
                <h2 className="text-xl font-bold text-white">Sign In to Command Console</h2>
                <p className="mt-1 text-xs text-slate-400">Personal Protection &amp; Multi-Tenant SOC</p>
              </div>

              <form onSubmit={handleSubmit} className="space-y-4">
                {error && <Alert variant="error" message={error} />}

                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-300">Email</label>
                  <div className="relative">
                    <Mail className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-3 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label className="text-xs font-medium text-slate-300">Password</label>
                    <Link to="/forgot-password" className="soc-accent-text text-[11px] hover:underline">
                      Forgot password?
                    </Link>
                  </div>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                    <input
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-10 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((s) => !s)}
                      className="absolute top-2.5 right-3 text-slate-400 hover:text-white"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="soc-btn-primary flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-bold transition hover:scale-[1.01] disabled:opacity-50"
                >
                  <span>{submitting ? 'Authenticating...' : 'Launch AI-SOC'}</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </form>

              <div className="mt-6 border-t border-white/10 pt-4">
                <div className="mb-2.5 flex items-center justify-between text-xs">
                  <span className="flex items-center gap-1.5 font-semibold text-slate-300">
                    <Zap className="h-3.5 w-3.5 text-amber-400" />
                    One-Click Demo Access
                  </span>
                  <span className="text-[11px] text-slate-500">Instant login</span>
                </div>

                <div className="grid grid-cols-2 gap-2">
                  {DEMO_ACCOUNTS.map((acc) => {
                    const Icon = acc.icon;
                    return (
                      <button
                        key={acc.email}
                        type="button"
                        disabled={submitting}
                        onClick={() => {
                          setEmail(acc.email);
                          setPassword(acc.pass);
                          performLogin(acc.email, acc.pass);
                        }}
                        className="cursor-pointer rounded-xl border border-white/10 bg-white/5 p-2.5 text-left transition hover:-translate-y-0.5 hover:border-white/30"
                      >
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                          <Icon className="soc-accent-text h-3.5 w-3.5" />
                          <span>{acc.label}</span>
                        </div>
                        <div className="mt-0.5 text-[10px] text-slate-400">{acc.scope}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <p className="mt-4 text-center text-xs text-slate-400">
                New user?{' '}
                <Link to="/register" className="soc-accent-text font-semibold hover:underline">
                  Create account
                </Link>
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
