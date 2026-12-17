import React, { useState } from 'react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { RiskChart } from '../../components/charts/RiskChart';

interface FileResult {
  filename: string;
  size_bytes: number;
  detected_type: string;
  entropy: number;
  hashes: { md5: string; sha256: string };
  yara_matches: Array<{ rule: string; severity: string; description: string }>;
  risk_score_100: number;
  classification: string;
  reasons: string[];
  execution_policy: string;
}

export const FileScanner: React.FC = () => {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<FileResult | null>(null);
  const [loading, setLoading] = useState(false);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      setResult(await api.post<FileResult>('/api/scanners/file', fd));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Static Malware &amp; File Scanner</h1>
      <Card
        title="Defensive Static Inspection"
        subtitle="Analyzes hashes, magic bytes, Shannon entropy, and YARA rules — never executes untrusted files"
      >
        <form onSubmit={handleUpload} className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <input
            type="file"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="text-sm text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-xs file:text-slate-200"
          />
          <Button type="submit" disabled={!file || loading}>Scan File</Button>
        </form>

        {result && (
          <div className="mt-5 flex flex-col gap-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4 sm:flex-row">
            <RiskChart score={result.risk_score_100} label={result.detected_type} />
            <div className="flex-1 space-y-2 text-xs">
              <div className="flex items-center gap-2">
                <Badge label={result.classification} />
                <span className="font-mono text-slate-400">{result.execution_policy}</span>
              </div>
              <div className="font-mono text-slate-400">SHA256: {result.hashes.sha256}</div>
              <div>Entropy: {result.entropy} | Size: {result.size_bytes} bytes</div>
              <ul className="list-disc space-y-1 pl-5 text-slate-300">
                {result.reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
};
