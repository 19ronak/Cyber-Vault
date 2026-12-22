import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Search, ShieldAlert } from 'lucide-react';
import { api } from '../../services/api';
import type { AppSettings, ThreatIntelSummary } from '../../types/security';
import { RiskIndicator } from '../../components/RiskIndicator';
import { formatDateTime } from '../../utils/format';

export function ThreatIntelligencePage() {
  const [search, setSearch] = useState('');
  const [data, setData] = useState<ThreatIntelSummary | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const loadIntel = async (query: string) => {
    setLoading(true);
    try {
      const [intel, cfg] = await Promise.all([
        api.getThreatIntel(query),
        api.getSettings(),
      ]);
      setData(intel);
      setSettings(cfg);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadIntel('');
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    void loadIntel(search);
  };

  const hasAnyIntel =
    data &&
    ((data.suspiciousFiles?.length ?? 0) > 0 ||
      (data.suspiciousUrls?.length ?? 0) > 0 ||
      (data.repeatedHashes?.length ?? 0) > 0 ||
      (data.repeatedDomains?.length ?? 0) > 0 ||
      (data.commonIndicators?.length ?? 0) > 0);

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
            <ShieldAlert className="w-4 h-4" />
            <span>THREAT INTELLIGENCE CENTRE</span>
          </div>
          <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
            Correlated Indicators, Hashes &amp; Domains
          </h2>
          <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400">
            Indicator telemetry aggregated strictly from your recorded inspections and optional external reputation feeds.
          </p>
        </div>

        <form onSubmit={handleSearch} className="flex items-center gap-2 w-full md:w-96">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Query SHA-256 hash or domain..."
              className="w-full h-9 pl-8 pr-3 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-xs font-mono"
            />
          </div>
          <button
            type="submit"
            className="px-4 h-9 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
          >
            Query
          </button>
        </form>
      </div>

      {/* Open Capability Summary Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 py-4 border-y border-zinc-200 dark:border-[#242429] text-xs">
        <div className="space-y-1">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-zinc-900 dark:text-white">
              Workspace Correlation Engine
            </span>
            <span className="font-mono text-[11px] text-lime-700 dark:text-lime-400">
              Active
            </span>
          </div>
          <p className="text-zinc-500 leading-relaxed">
            Tracks repeated SHA-256 hashes, recurring suspicious domains, and evidence finding frequencies across your scan archive.
          </p>
        </div>

        <div className="space-y-1">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-zinc-900 dark:text-white">
              External Hash &amp; URL Reputation
            </span>
            <span className="font-mono text-[11px] text-zinc-500">
              {settings?.enableExternalIntel ? 'Default On' : 'On Demand'}
            </span>
          </div>
          <p className="text-zinc-500 leading-relaxed">
            Checks SHA-256 fingerprints and normalized URLs against external threat reputation sources when enabled per scan.
          </p>
        </div>

        <div className="space-y-1">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-zinc-900 dark:text-white">
              Strict Workspace Isolation
            </span>
            <span className="font-mono text-[11px] text-lime-700 dark:text-lime-400">
              Scoped
            </span>
          </div>
          <p className="text-zinc-500 leading-relaxed">
            Threat telemetry is calculated exclusively from your account&apos;s persisted FileSentry and LinkShield investigations.
          </p>
        </div>
      </div>

      {loading || !data ? (
        <div className="h-64 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
      ) : !hasAnyIntel ? (
        <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-10 text-center forensic-grid">
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
            No threat indicators have been recorded yet
          </h3>
          <p className="mt-1.5 text-xs text-zinc-500 max-w-lg mx-auto">
            CyberVault populates threat intelligence tables strictly from your verified FileSentry and LinkShield investigations. Once suspicious artifacts, hashes, or domains are detected, correlations will appear here.
          </p>
        </div>
      ) : (
        <div className="space-y-8">
          {/* Indicator Frequency Visualization */}
          {data.commonIndicators.length > 0 && (
            <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-6">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                    Observed Threat Indicator Distribution
                  </h3>
                  <p className="text-[11px] text-zinc-500">
                    Frequency across FileSentry (lime) and LinkShield (amber)
                  </p>
                </div>
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.commonIndicators.slice(0, 8)} layout="vertical">
                    <CartesianGrid strokeDasharray="2 4" stroke="rgba(161,161,170,0.12)" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#71717A' }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={200}
                      tick={{ fontSize: 11, fill: '#A1A1AA' }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#111113',
                        border: '1px solid #2C2C33',
                        borderRadius: '2px',
                        fontSize: '11px',
                      }}
                    />
                    <Bar dataKey="count" name="Occurrences" radius={[0, 2, 2, 0]}>
                      {data.commonIndicators.slice(0, 8).map((entry, idx) => (
                        <Cell
                          key={`${entry.name}_${idx}`}
                          fill={entry.module === 'file' ? '#A3E635' : '#F59E0B'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>
          )}

          {/* Technical Tables */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Suspicious Domains */}
            <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-xs font-display font-semibold text-zinc-900 dark:text-white">
                Suspicious URLs &amp; Domains ({data.suspiciousUrls.length})
              </div>
              {data.suspiciousUrls.length === 0 ? (
                <div className="p-6 text-xs text-zinc-500 text-center">
                  No suspicious URLs recorded.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-[#242429] text-zinc-500">
                        <th className="py-2 px-4 font-medium">Domain</th>
                        <th className="py-2 px-4 font-medium">Risk</th>
                        <th className="py-2 px-4 font-medium text-right">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                      {data.suspiciousUrls.map((s) => (
                        <tr
                          key={s.id}
                          onClick={() => navigate(`/scans/${s.id}`)}
                          className="hover:bg-zinc-50 dark:hover:bg-[#17171A] cursor-pointer"
                        >
                          <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[200px] truncate">
                            {s.targetSecondary}
                          </td>
                          <td className="py-2.5 px-4">
                            <RiskIndicator level={s.riskLevel} compact />
                          </td>
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500">
                            {formatDateTime(s.createdAt)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Repeated File Hashes */}
            <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-xs font-display font-semibold text-zinc-900 dark:text-white">
                {search.trim() ? 'Matching SHA-256 Hashes' : 'Repeated File Hashes'} ({data.repeatedHashes.length})
              </div>
              {data.repeatedHashes.length === 0 ? (
                <div className="p-6 text-xs text-zinc-500 text-center">
                  No repeated file hashes observed yet.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-[#242429] text-zinc-500">
                        <th className="py-2 px-4 font-medium">SHA-256</th>
                        <th className="py-2 px-4 font-medium">Latest Asset</th>
                        <th className="py-2 px-4 font-medium text-right">Count</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                      {data.repeatedHashes.map((h) => (
                        <tr key={h.sha256}>
                          <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[170px] truncate">
                            {h.sha256}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-zinc-500 max-w-[140px] truncate">
                            {h.latestTarget}
                          </td>
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums">
                            {h.count}x
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Suspicious Files */}
            <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-xs font-display font-semibold text-zinc-900 dark:text-white">
                Flagged Artifacts ({data.suspiciousFiles.length})
              </div>
              {data.suspiciousFiles.length === 0 ? (
                <div className="p-6 text-xs text-zinc-500 text-center">
                  No suspicious files recorded.
                </div>
              ) : (
                <div className="divide-y divide-zinc-200 dark:divide-[#222227]">
                  {data.suspiciousFiles.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => navigate(`/scans/${s.id}`)}
                      className="w-full text-left px-5 py-3 hover:bg-zinc-50 dark:hover:bg-[#17171A] flex items-center justify-between gap-3 text-xs cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {s.target}
                        </div>
                        <div className="font-mono text-[11px] text-zinc-500 truncate">
                          {s.targetSecondary ? `${s.targetSecondary.slice(0, 24)}...` : '—'}
                        </div>
                      </div>
                      <RiskIndicator level={s.riskLevel} compact />
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Common Indicators */}
            <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-xs font-display font-semibold text-zinc-900 dark:text-white">
                Threat Categories &amp; Indicators ({data.commonIndicators.length})
              </div>
              {data.commonIndicators.length === 0 ? (
                <div className="p-6 text-xs text-zinc-500 text-center">
                  No indicators recorded yet.
                </div>
              ) : (
                <div className="divide-y divide-zinc-200 dark:divide-[#222227]">
                  {data.commonIndicators.map((ci) => (
                    <div
                      key={`${ci.module}_${ci.name}`}
                      className="px-5 py-3 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {ci.name}
                        </div>
                        <div className="text-[11px] font-mono text-zinc-500">
                          {ci.module === 'file' ? 'FileSentry' : 'LinkShield'} · {ci.category}
                        </div>
                      </div>
                      <span className="font-mono tabular-nums text-zinc-600 dark:text-zinc-300 shrink-0">
                        {ci.count}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
