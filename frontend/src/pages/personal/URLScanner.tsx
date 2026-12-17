import React, { useState } from 'react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { RiskChart } from '../../components/charts/RiskChart';

interface URLResult {
  url: string;
  risk_score: number;
  risk_score_100: number;
  classification: string;
  confidence_pct: number;
  advisory: string;
  reasons: string[];
}

interface PhishingResult {
  classification: string;
  risk_score_100: number;
  phishing_probability: number;
  reasons: string[];
  extracted_urls: string[];
}

export const URLScanner: React.FC = () => {
  const [url, setUrl] = useState('http://secure-login-example.xyz/verify/account');
  const [urlResult, setUrlResult] = useState<URLResult | null>(null);
  const [subject, setSubject] = useState('URGENT: Verify Your Corporate Account Immediately');
  const [sender, setSender] = useState('security@micros0ft-verify.xyz');
  const [body, setBody] = useState('Click http://secure-login-example.xyz/verify/account within 2 hours or your account will be suspended.');
  const [phishingResult, setPhishingResult] = useState<PhishingResult | null>(null);
  const [loading, setLoading] = useState(false);

  const scanUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      setUrlResult(await api.post<URLResult>('/api/scanners/url', { url }));
    } finally {
      setLoading(false);
    }
  };

  const scanPhishing = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      setPhishingResult(await api.post<PhishingResult>('/api/scanners/phishing', { subject, sender, body }));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">URL &amp; Phishing Scanner</h1>

      <Card title="Malicious URL Detection" subtitle="Extracts lexical, domain, entropy, and brand-impersonation features">
        <form onSubmit={scanUrl} className="flex flex-col gap-3 sm:flex-row">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <Button type="submit" disabled={loading}>Analyze URL</Button>
        </form>

        {urlResult && (
          <div className="mt-5 flex flex-col gap-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4 sm:flex-row sm:items-center">
            <RiskChart score={urlResult.risk_score_100} label={`Confidence ${urlResult.confidence_pct}%`} />
            <div className="flex-1 space-y-2">
              <div className="flex items-center gap-2">
                <Badge label={urlResult.classification} />
                <span className="font-mono text-xs text-slate-400">Score: {urlResult.risk_score}</span>
              </div>
              <p className="text-sm text-slate-200">{urlResult.advisory}</p>
              <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
                {urlResult.reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        )}
      </Card>

      <Card title="Email / Message Phishing Analyzer" subtitle="NLP TF-IDF + urgency/credential indicators + embedded link scan">
        <form onSubmit={scanPhishing} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <input
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="Sender email"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
            <input
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="Email subject"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <textarea
            rows={4}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <Button type="submit" disabled={loading}>Analyze Message</Button>
        </form>

        {phishingResult && (
          <div className="mt-5 flex flex-col gap-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4 sm:flex-row sm:items-center">
            <RiskChart score={phishingResult.risk_score_100} label="Phishing Risk" />
            <div className="flex-1 space-y-2">
              <Badge label={phishingResult.classification} />
              <ul className="list-disc space-y-1 pl-5 text-xs text-slate-300">
                {phishingResult.reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
};
