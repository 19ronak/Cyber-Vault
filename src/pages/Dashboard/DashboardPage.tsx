import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ArrowUpRight,
  FileSearch,
  FileText,
  Globe,
  History,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../../services/api';
import type { DashboardStats } from '../../types/security';
import { RiskIndicator } from '../../components/RiskIndicator';
import { formatDateTime } from '../../utils/format';
import { useAuth } from '../../context/AuthContext';

const RISK_COLORS: Record<string, string> = {
  'Minimal Risk': '#84CC16',
  'No Suspicious Indicators Found': '#84CC16',
  'Low Risk': '#FBBF24',
  'Medium Risk': '#F59E0B',
  'High Risk': '#EA580C',
  'Critical Risk': '#EF4444',
  Inconclusive: '#71717A',
};

const FORMAT_PALETTE = ['#A3E635', '#F59E0B', '#EA580C', '#E4E4E7', '#71717A', '#EF4444'];

const TOOLTIP_STYLE = {
  backgroundColor: '#111113',
  border: '1px solid #2C2C33',
  borderRadius: '2px',
  fontSize: '11px',
  fontFamily: 'IBM Plex Mono, monospace',
  color: '#F4F4F5',
};

export function DashboardPage() {
  const { user } = useAuth();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getDashboard();
      setStats(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-56 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 h-48 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
          <div className="lg:col-span-7 h-48 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
        </div>
      </div>
    );
  }

  if (error || !stats) {
    return (
      <div className="rounded-[3px] border border-red-500/35 bg-red-500/10 p-6 text-xs text-red-600 dark:text-red-400 flex items-center justify-between">
        <span>Failed to load Security Operations Centre metrics: {error || 'Unknown error'}</span>
        <button
          type="button"
          onClick={load}
          className="px-3 py-1.5 rounded-[2px] bg-red-600 text-white font-medium cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  const { totals } = stats;

  const dateMap = new Map<string, { date: string; files: number; urls: number }>();
  for (const row of stats.fileActivityOverTime || []) {
    dateMap.set(row.date, { date: row.date, files: row.count, urls: 0 });
  }
  for (const row of stats.urlActivityOverTime || []) {
    const existing = dateMap.get(row.date) || { date: row.date, files: 0, urls: 0 };
    existing.urls = row.count;
    dateMap.set(row.date, existing);
  }
  const combinedTimeline = Array.from(dateMap.values()).sort((a, b) =>
    a.date.localeCompare(b.date)
  );

  const fileSharePct =
    totals.totalScans > 0 ? Math.round((totals.totalFileScans / totals.totalScans) * 100) : 0;
  const urlSharePct = totals.totalScans > 0 ? 100 - fileSharePct : 0;

  return (
    <div className="space-y-8">
      {/* HERO: Security Operations Centre */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-zinc-200 dark:divide-[#242429]">
          {/* Command Header */}
          <div className="lg:col-span-5 p-7 forensic-grid flex flex-col justify-between gap-7">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                  {user?.fullName ? `${user.fullName}'s Workspace` : 'CyberVault Forensics Workstation'}
                </span>
                <button
                  type="button"
                  onClick={load}
                  className="inline-flex items-center gap-1.5 text-[11px] font-mono text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Sync</span>
                </button>
              </div>
              <h2 className="mt-3 text-2xl sm:text-3xl font-display font-bold tracking-tight text-zinc-950 dark:text-white text-balance">
                Security Operations Centre
              </h2>
              <p className="mt-2.5 text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-md">
                Monitor, inspect, and investigate suspicious files and URLs inside your private security workspace.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-4 border-t border-zinc-200 dark:border-[#242429] text-xs">
              <Link
                to="/history"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A] font-medium transition-colors"
              >
                <History className="w-3.5 h-3.5" />
                <span>Investigation Archive</span>
              </Link>
              <Link
                to="/reports"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A] font-medium transition-colors"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>PDF Reports</span>
              </Link>
            </div>
          </div>

          {/* Two Distinct Investigation Launch Bays */}
          <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-zinc-200 dark:divide-[#242429]">
            {/* FileSentry Entry */}
            <div className="p-7 flex flex-col justify-between gap-6 bg-white dark:bg-[#111113] hover:bg-zinc-50 dark:hover:bg-[#151518] transition-colors">
              <div>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs font-mono font-semibold text-lime-700 dark:text-lime-400">
                    <FileSearch className="w-4 h-4" />
                    <span>FILESENTRY</span>
                  </div>
                  <span className="text-[11px] font-mono text-zinc-400 dark:text-zinc-500">
                    01 · File Forensics
                  </span>
                </div>
                <p className="mt-3.5 text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  Inspect suspicious files, verify integrity, analyse metadata, and identify structural threats.
                </p>
                <div className="mt-3 text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                  Magic bytes · SHA-256 · Entropy · Archive audit
                </div>
              </div>
              <Link
                to="/filesentry"
                className="inline-flex items-center justify-between px-4 py-2.5 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 hover:bg-zinc-800 dark:hover:bg-lime-300 text-xs font-semibold transition-colors"
              >
                <span>Open FileSentry</span>
                <ArrowUpRight className="w-4 h-4" />
              </Link>
            </div>

            {/* LinkShield Entry */}
            <div className="p-7 flex flex-col justify-between gap-6 bg-white dark:bg-[#111113] hover:bg-zinc-50 dark:hover:bg-[#151518] transition-colors">
              <div>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs font-mono font-semibold text-amber-700 dark:text-amber-400">
                    <Globe className="w-4 h-4" />
                    <span>LINKSHIELD</span>
                  </div>
                  <span className="text-[11px] font-mono text-zinc-400 dark:text-zinc-500">
                    02 · URL Telemetry
                  </span>
                </div>
                <p className="mt-3.5 text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  Investigate suspicious URLs, inspect domains, trace redirects, and evaluate phishing risk.
                </p>
                <div className="mt-3 text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                  Phishing · Domain age · TLS posture · Redirect hops
                </div>
              </div>
              <Link
                to="/linkshield"
                className="inline-flex items-center justify-between px-4 py-2.5 rounded-[2px] border border-amber-600/40 dark:border-amber-400/40 bg-amber-500/10 text-amber-800 dark:text-amber-300 hover:bg-amber-500/20 text-xs font-semibold transition-colors"
              >
                <span>Open LinkShield</span>
                <ArrowUpRight className="w-4 h-4" />
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* STRUCTURED ASYMMETRIC INTELLIGENCE LEDGER */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: 2x2 Inspection Matrix + Split Proportion */}
        <div className="lg:col-span-5 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] flex flex-col justify-between">
          <div className="grid grid-cols-2 divide-x divide-y divide-zinc-200 dark:divide-[#242429]">
            <div className="p-5">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Total File Inspections
              </div>
              <div className="mt-2 text-2xl font-mono font-semibold tabular-nums text-zinc-950 dark:text-white">
                {totals.totalFileScans}
              </div>
            </div>
            <div className="p-5">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Total URL Investigations
              </div>
              <div className="mt-2 text-2xl font-mono font-semibold tabular-nums text-zinc-950 dark:text-white">
                {totals.totalUrlScans}
              </div>
            </div>
            <div className="p-5">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Clean Assessments
              </div>
              <div className="mt-2 text-2xl font-mono font-semibold tabular-nums text-lime-700 dark:text-lime-400">
                {totals.cleanAssessments}
              </div>
            </div>
            <div className="p-5">
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Inconclusive Scans
              </div>
              <div className="mt-2 text-2xl font-mono font-semibold tabular-nums text-zinc-600 dark:text-zinc-300">
                {totals.inconclusiveAssessments}
              </div>
            </div>
          </div>

          <div className="px-5 py-3.5 border-t border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] space-y-2">
            <div className="flex items-center justify-between text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
              <span>File vs URL Distribution</span>
              <span>
                {fileSharePct}% File · {urlSharePct}% URL
              </span>
            </div>
            <div className="h-1.5 w-full bg-zinc-200 dark:bg-[#1C1C21] flex overflow-hidden">
              {totals.totalScans > 0 && (
                <>
                  <div
                    className="h-full bg-lime-500 transition-all"
                    style={{ width: `${fileSharePct}%` }}
                  />
                  <div
                    className="h-full bg-amber-500 transition-all"
                    style={{ width: `${urlSharePct}%` }}
                  />
                </>
              )}
            </div>
          </div>
        </div>

        {/* Right: Suspicious Findings + Live Indicator Feed */}
        <div className="lg:col-span-7 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] flex flex-col">
          <div className="grid grid-cols-2 divide-x divide-zinc-200 dark:divide-[#242429] border-b border-zinc-200 dark:border-[#242429]">
            <div className="p-5 flex items-center justify-between">
              <div>
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Suspicious File Findings
                </div>
                <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-orange-600 dark:text-orange-400">
                  {totals.suspiciousFiles}
                </div>
              </div>
              <span className="text-[11px] font-mono text-zinc-400">FileSentry</span>
            </div>
            <div className="p-5 flex items-center justify-between">
              <div>
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Suspicious URL Findings
                </div>
                <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-amber-600 dark:text-amber-400">
                  {totals.suspiciousUrls}
                </div>
              </div>
              <span className="text-[11px] font-mono text-zinc-400">LinkShield</span>
            </div>
          </div>

          <div className="flex-1 flex flex-col">
            <div className="px-5 py-3 border-b border-zinc-200 dark:border-[#242429] flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                <ShieldAlert className="w-3.5 h-3.5 text-orange-500" />
                <span>Recent Threat Indicators</span>
              </div>
              <Link
                to="/threat-intel"
                className="text-[11px] font-mono text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
              >
                Intel Console
              </Link>
            </div>
            {(stats.recentThreatIndicators?.length ?? 0) === 0 ? (
              <div className="p-7 text-xs text-zinc-500 dark:text-zinc-400 flex-1 flex items-center justify-center text-center">
                No elevated threat indicators detected yet. Indicators appear automatically as investigations uncover risk signals.
              </div>
            ) : (
              <div className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {stats.recentThreatIndicators.slice(0, 4).map((ind) => (
                  <button
                    key={ind.id}
                    type="button"
                    onClick={() => navigate(`/scans/${ind.scanId}`)}
                    className="w-full text-left px-5 py-3 hover:bg-zinc-50 dark:hover:bg-[#17171A] flex items-center justify-between gap-3 text-xs transition-colors cursor-pointer"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                        {ind.findingName}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 truncate">
                        {ind.module === 'file' ? 'FileSentry' : 'LinkShield'} · {ind.target}
                      </div>
                    </div>
                    <span
                      className={`font-mono text-[10px] uppercase px-1.5 py-0.5 border rounded-[2px] shrink-0 ${
                        ind.severity === 'critical'
                          ? 'text-red-500 border-red-500/35 bg-red-500/10'
                          : ind.severity === 'high'
                            ? 'text-orange-500 border-orange-500/35 bg-orange-500/10'
                            : 'text-amber-500 border-amber-500/35 bg-amber-500/10'
                      }`}
                    >
                      {ind.severity}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* ANALYTICAL VISUALIZATIONS */}
      {totals.totalScans === 0 ? (
        <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-9 forensic-grid">
          <div className="max-w-2xl">
            <div className="text-[11px] font-mono text-lime-700 dark:text-lime-400">
              Telemetry Zero-State
            </div>
            <h3 className="mt-1.5 text-base font-display font-semibold text-zinc-900 dark:text-white">
              Your workspace currently contains 0 recorded investigations
            </h3>
            <p className="mt-2 text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
              CyberVault displays live investigation analytics directly from your FileSentry and LinkShield records. Run your first file inspection or URL investigation to populate activity timelines and threat breakdowns.
            </p>
            <div className="mt-5 flex flex-wrap gap-3">
              <Link
                to="/filesentry"
                className="px-4 py-2 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold"
              >
                Inspect First File
              </Link>
              <Link
                to="/linkshield"
                className="px-4 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium text-zinc-700 dark:text-zinc-300"
              >
                Analyse First URL
              </Link>
            </div>
          </div>
        </section>
      ) : (
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Investigation Activity Over Time */}
          <div className="lg:col-span-7 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-6">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Investigation Activity Over Time
                </h3>
                <p className="text-[11px] text-zinc-500">
                  Daily FileSentry &amp; LinkShield volume
                </p>
              </div>
              <div className="flex items-center gap-4 text-[11px] font-mono text-zinc-500">
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 bg-lime-400 inline-block" /> FileSentry
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 bg-amber-400 inline-block" /> LinkShield
                </span>
              </div>
            </div>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={combinedTimeline}>
                  <CartesianGrid strokeDasharray="2 4" stroke="rgba(161,161,170,0.12)" />
                  <XAxis dataKey="date" tick={{ fontSize: 11, fill: '#71717A' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#71717A' }} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="files"
                    name="FileSentry"
                    stroke="#A3E635"
                    fill="#A3E635"
                    fillOpacity={0.12}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="urls"
                    name="LinkShield"
                    stroke="#F59E0B"
                    fill="#F59E0B"
                    fillOpacity={0.12}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Threat Severity / Risk Classification */}
          <div className="lg:col-span-5 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-6">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
              Threat Severity Distribution
            </h3>
            <p className="text-[11px] text-zinc-500 mb-3">
              Classification breakdown across all scans
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 items-center gap-4">
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.riskDistribution || []}
                      dataKey="count"
                      nameKey="riskLevel"
                      innerRadius={42}
                      outerRadius={68}
                      paddingAngle={2}
                    >
                      {(stats.riskDistribution || []).map((entry) => (
                        <Cell
                          key={entry.riskLevel}
                          fill={RISK_COLORS[entry.riskLevel] || '#71717A'}
                        />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-1.5">
                {(stats.riskDistribution || []).map((r) => (
                  <div key={r.riskLevel} className="flex items-center justify-between text-xs gap-2">
                    <div className="flex items-center gap-2 text-zinc-600 dark:text-zinc-300 truncate">
                      <span
                        className="w-2 h-2 rounded-[1px] shrink-0"
                        style={{ backgroundColor: RISK_COLORS[r.riskLevel] || '#71717A' }}
                      />
                      <span className="truncate">{r.riskLevel}</span>
                    </div>
                    <span className="font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {r.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* File Format Distribution */}
          <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-6">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white mb-3">
              File Format Distribution
            </h3>
            {(stats.fileTypeDistribution?.length ?? 0) === 0 ? (
              <div className="h-44 flex items-center justify-center text-xs text-zinc-500">
                No file inspections recorded yet.
              </div>
            ) : (
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.fileTypeDistribution} layout="vertical">
                    <CartesianGrid strokeDasharray="2 4" stroke="rgba(161,161,170,0.12)" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#71717A' }} />
                    <YAxis
                      type="category"
                      dataKey="category"
                      width={92}
                      tick={{ fontSize: 11, fill: '#A1A1AA' }}
                    />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" name="Files" radius={[0, 2, 2, 0]}>
                      {stats.fileTypeDistribution.map((entry, idx) => (
                        <Cell
                          key={entry.category}
                          fill={FORMAT_PALETTE[idx % FORMAT_PALETTE.length]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* Threat Category Distribution */}
          <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-6">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white mb-3">
              Threat Category Distribution
            </h3>
            {(stats.threatCategoryDistribution?.length ?? 0) === 0 ? (
              <div className="h-44 flex items-center justify-center text-xs text-zinc-500">
                No elevated threat categories observed across recorded scans.
              </div>
            ) : (
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.threatCategoryDistribution} layout="vertical">
                    <CartesianGrid strokeDasharray="2 4" stroke="rgba(161,161,170,0.12)" />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#71717A' }} />
                    <YAxis
                      type="category"
                      dataKey="category"
                      width={120}
                      tick={{ fontSize: 11, fill: '#A1A1AA' }}
                    />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" name="Findings" fill="#EA580C" radius={[0, 2, 2, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </section>
      )}

      {/* RECENT INVESTIGATION ACTIVITY LEDGER */}
      {(stats.recentScans?.length ?? 0) > 0 && (
        <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] flex items-center justify-between">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
              Recent Investigation Activity
            </h3>
            <Link
              to="/history"
              className="text-xs font-mono text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
            >
              Open full archive
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#242429] text-zinc-500 dark:text-zinc-400 bg-zinc-50 dark:bg-[#0D0D0F]">
                  <th className="py-2.5 px-4 font-medium">Scan ID</th>
                  <th className="py-2.5 px-4 font-medium">Asset Name</th>
                  <th className="py-2.5 px-4 font-medium">Scan Type</th>
                  <th className="py-2.5 px-4 font-medium">Risk Classification</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {stats.recentScans.map((scan) => {
                  const statusLabel =
                    scan.urlDetails?.networkOutcome === 'ssrf_policy_blocked' ||
                    scan.urlDetails?.redirectChain?.blocked
                      ? 'Blocked (Policy)'
                      : scan.scanStatus === 'completed_with_limitations'
                        ? 'Completed (Limited)'
                        : scan.scanStatus === 'failed'
                          ? 'Failed'
                          : scan.riskLevel === 'Inconclusive'
                            ? 'Partial'
                            : 'Completed';
                  return (
                    <tr
                      key={scan.id}
                      onClick={() => navigate(`/scans/${scan.id}`)}
                      className="hover:bg-zinc-50 dark:hover:bg-[#17171A] cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-zinc-500 whitespace-nowrap">
                        {scan.id}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[260px] truncate">
                        {scan.target}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span
                          className={`font-mono text-[11px] ${
                            scan.module === 'file'
                              ? 'text-lime-700 dark:text-lime-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }`}
                        >
                          {scan.module === 'file' ? 'FileSentry' : 'LinkShield'}
                        </span>
                      </td>
                      <td className="py-2.5 px-4">
                        <RiskIndicator level={scan.riskLevel} compact />
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                        {statusLabel}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                        {formatDateTime(scan.createdAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
