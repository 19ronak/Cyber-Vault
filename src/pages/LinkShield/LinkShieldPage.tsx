import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ClipboardPaste,
  GitBranch,
  Globe,
  Lock,
  Play,
  Plus,
  SearchCode,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../../services/api';
import type { ScanRecord } from '../../types/security';
import { ScanStageTracker } from '../../components/ScanStageTracker';
import { RiskIndicator } from '../../components/RiskIndicator';
import { formatDateTime } from '../../utils/format';
import { useNotifications } from '../../context/NotificationContext';

const LINKSHIELD_STAGES = [
  'Validating URL',
  'Parsing domain information',
  'Analysing URL structure',
  'Checking DNS and certificate information',
  'Inspecting redirects',
  'Checking threat intelligence',
  'Preparing report',
];

const CAPABILITIES = [
  {
    title: 'URL Structure Analysis',
    detail: 'Protocol, host, subdomain depth, port, encoded characters, and embedded redirect parameters.',
    icon: SearchCode,
  },
  {
    title: 'Domain & DNS Telemetry',
    detail: 'Registration age, registrar, nameservers, A/AAAA, MX, and TXT DNS records.',
    icon: Globe,
  },
  {
    title: 'Phishing & Lookalike Detection',
    detail: 'Brand impersonation, homoglyphs, Punycode IDN, and deceptive credential paths.',
    icon: AlertCircle,
  },
  {
    title: 'HTTPS & TLS Inspection',
    detail: 'Live certificate issuer, validity window, hostname match, and TLS protocol posture.',
    icon: Lock,
  },
  {
    title: 'Guarded Redirect Inspection',
    detail: 'Multi-hop redirect tracing with strict private and internal destination protections on every hop.',
    icon: GitBranch,
  },
  {
    title: 'Reputation Lookup',
    detail: 'Optional external domain and URL reputation lookup when enabled for an investigation.',
    icon: ShieldCheck,
  },
];

export function LinkShieldPage() {
  const [urlInput, setUrlInput] = useState('');
  const [batchText, setBatchText] = useState('');
  const [batchMode, setBatchMode] = useState(false);
  const [queuedUrls, setQueuedUrls] = useState<string[]>([]);
  const [enableRedirects, setEnableRedirects] = useState(true);
  const [enableIntel, setEnableIntel] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [pasteNotice, setPasteNotice] = useState<string | null>(null);
  const [batchErrors, setBatchErrors] = useState<Array<{ url: string; error: string }>>([]);
  const [completedScans, setCompletedScans] = useState<ScanRecord[]>([]);
  const [recentUrls, setRecentUrls] = useState<ScanRecord[]>([]);
  const navigate = useNavigate();
  const { refreshNotifications } = useNotifications();

  const loadContext = async () => {
    try {
      const [s, history] = await Promise.all([
        api.getSettings(),
        api.listScans({ module: 'url', pageSize: 8 }),
      ]);
      setEnableRedirects(s.enableRedirectInspection);
      setEnableIntel(s.enableExternalIntel);
      setRecentUrls(history.items);
    } catch {
      // ignore initial fetch error
    }
  };

  useEffect(() => {
    void loadContext();
  }, []);

  useEffect(() => {
    if (!scanning) return;
    setActiveStage(0);
    const timer = setInterval(() => {
      setActiveStage((prev) =>
        prev < LINKSHIELD_STAGES.length - 1 ? prev + 1 : prev
      );
    }, 450);
    return () => clearInterval(timer);
  }, [scanning]);

  const handlePasteClipboard = async () => {
    setPasteNotice(null);
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (!text) {
        setPasteNotice('Clipboard is empty.');
        return;
      }
      if (batchMode) {
        setBatchText((prev) => (prev ? `${prev}\n${text}` : text));
      } else {
        setUrlInput(text);
      }
      setPasteNotice('Pasted from clipboard.');
      setTimeout(() => setPasteNotice(null), 2000);
    } catch {
      setPasteNotice('Clipboard access denied by browser; paste directly into the field.');
    }
  };

  const addToQueue = () => {
    const trimmed = urlInput.trim();
    if (!trimmed) return;
    setError(null);
    if (!queuedUrls.includes(trimmed) && queuedUrls.length < 15) {
      setQueuedUrls((prev) => [...prev, trimmed]);
    }
    setUrlInput('');
  };

  const runScan = async (urlsToScan: string[]) => {
    const cleaned = urlsToScan.map((u) => u.trim()).filter(Boolean);
    if (cleaned.length === 0) {
      setError('Enter at least one URL to inspect.');
      return;
    }

    setScanning(true);
    setError(null);
    setBatchErrors([]);
    setCompletedScans([]);

    try {
      const res = await api.scanUrls(cleaned, {
        enableExternalIntel: enableIntel,
        enableRedirectInspection: enableRedirects,
      });
      setCompletedScans(res.scans);
      setBatchErrors(res.errors || []);
      void refreshNotifications(true);
      await loadContext();
      if (res.scans.length === 1 && (!res.errors || res.errors.length === 0)) {
        navigate(`/scans/${res.scans[0].id}`);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setScanning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (batchMode) {
      const lines = batchText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const combined = Array.from(new Set([...queuedUrls, ...lines])).slice(0, 15);
      void runScan(combined);
    } else if (queuedUrls.length > 0 && !urlInput.trim()) {
      void runScan(queuedUrls);
    } else if (urlInput.trim()) {
      void runScan([urlInput.trim()]);
    }
  };

  return (
    <div className="space-y-8">
      {/* Console Header */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-amber-700 dark:text-amber-400">
            <Globe className="w-4 h-4" />
            <span>LINKSHIELD THREAT CONSOLE</span>
          </div>
          <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
            URL &amp; Domain Threat Investigation
          </h2>
          <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400 max-w-2xl leading-relaxed">
            Inspect domain registration, TLS certificates, phishing indicators, and multi-hop redirects safely without visiting targets in your browser.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 rounded-[2px] border border-zinc-300 dark:border-[#242429] bg-zinc-100 dark:bg-[#0D0D0F] text-xs self-start md:self-auto">
          <button
            type="button"
            onClick={() => setBatchMode(false)}
            className={`px-3 py-1.5 rounded-[2px] font-medium transition-colors cursor-pointer ${
              !batchMode
                ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                : 'text-zinc-600 dark:text-zinc-400'
            }`}
          >
            Single Target
          </button>
          <button
            type="button"
            onClick={() => setBatchMode(true)}
            className={`px-3 py-1.5 rounded-[2px] font-medium transition-colors cursor-pointer ${
              batchMode
                ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                : 'text-zinc-600 dark:text-zinc-400'
            }`}
          >
            Batch Targets
          </button>
        </div>
      </div>

      {/* Prominent URL Command Input */}
      <form
        onSubmit={handleSubmit}
        className="rounded-[3px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] overflow-hidden"
      >
        <div className="p-6 forensic-grid space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <label
              htmlFor={batchMode ? 'linkshield-batch-input' : 'linkshield-url-input'}
              className="font-mono font-medium text-zinc-700 dark:text-zinc-300"
            >
              {batchMode
                ? 'Target URLs (one per line, max 15)'
                : 'Target URL (HTTP/HTTPS, Punycode IDN, ports, query parameters, shorteners)'}
            </label>
            <div className="flex items-center gap-3">
              {pasteNotice && (
                <span className="font-mono text-[11px] text-amber-600 dark:text-amber-400">
                  {pasteNotice}
                </span>
              )}
              <button
                type="button"
                onClick={handlePasteClipboard}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#17171A] text-[11px] font-mono text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1F1F24] cursor-pointer"
              >
                <ClipboardPaste className="w-3 h-3" />
                <span>Paste from Clipboard</span>
              </button>
            </div>
          </div>

          {!batchMode ? (
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                id="linkshield-url-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://portal.example-domain.test/session?ref=audit"
                className="flex-1 h-11 px-3.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-sm font-mono text-zinc-950 dark:text-zinc-100 placeholder:text-zinc-400 dark:placeholder:text-zinc-600 focus:outline-none focus:border-amber-500"
              />
              <button
                type="button"
                onClick={addToQueue}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 h-11 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#17171A] text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1F1F24] whitespace-nowrap cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Queue</span>
              </button>
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex items-center justify-center gap-2 px-5 h-11 rounded-[2px] bg-amber-500 hover:bg-amber-400 text-zinc-950 text-xs font-semibold disabled:opacity-50 whitespace-nowrap transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{scanning ? 'Investigating...' : 'Analyse URL'}</span>
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              <textarea
                id="linkshield-batch-input"
                rows={5}
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
                placeholder={'https://portal.example-domain.test/login\nhttps://docs.example-org.test/invoice?id=104'}
                className="w-full p-3.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-xs font-mono text-zinc-950 dark:text-zinc-100 placeholder:text-zinc-400 dark:placeholder:text-zinc-600 focus:outline-none focus:border-amber-500"
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={scanning}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-[2px] bg-amber-500 hover:bg-amber-400 text-zinc-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{scanning ? 'Running Batch...' : 'Analyse Batch URLs'}</span>
                </button>
              </div>
            </div>
          )}

          <div className="text-[11px] font-mono text-zinc-500">
            Non-web schemes (javascript:, file:, data:) are rejected automatically prior to inspection.
          </div>

          {queuedUrls.length > 0 && (
            <div className="pt-3 border-t border-zinc-200 dark:border-[#242429] space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono text-zinc-700 dark:text-zinc-300">
                  Queued Targets ({queuedUrls.length})
                </span>
                <button
                  type="button"
                  onClick={() => runScan(queuedUrls)}
                  disabled={scanning}
                  className="font-mono text-amber-700 dark:text-amber-400 hover:underline cursor-pointer"
                >
                  Analyse All Queued
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                {queuedUrls.map((u) => (
                  <div
                    key={u}
                    className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#17171A] text-xs font-mono max-w-xs"
                  >
                    <span className="truncate">{u}</span>
                    <button
                      type="button"
                      onClick={() =>
                        setQueuedUrls((prev) => prev.filter((item) => item !== u))
                      }
                      className="text-zinc-400 hover:text-red-500 cursor-pointer"
                      aria-label={`Remove ${u}`}
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Bottom Option Strip */}
        <div className="px-6 py-3.5 border-t border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-col md:flex-row md:items-center md:justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-6">
            <label className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableRedirects}
                onChange={(e) => setEnableRedirects(e.target.checked)}
                className="rounded-[2px] border-zinc-400 accent-amber-500"
              />
              <span>Trace redirects (private network guarded)</span>
            </label>
            <label className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableIntel}
                onChange={(e) => setEnableIntel(e.target.checked)}
                className="rounded-[2px] border-zinc-400 accent-amber-500"
              />
              <span>Include external threat reputation lookup</span>
            </label>
          </div>
          <span className="font-mono text-[11px] text-zinc-500">
            Blocks internal, loopback &amp; private network hops
          </span>
        </div>
      </form>

      {error && (
        <div className="rounded-[3px] border border-red-500/35 bg-red-500/10 p-4 flex items-start gap-2.5 text-xs text-red-600 dark:text-red-400">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {batchErrors.length > 0 && (
        <div className="rounded-[3px] border border-amber-500/35 bg-amber-500/10 p-4 space-y-1 text-xs text-amber-800 dark:text-amber-300">
          <div className="font-semibold">Rejected Targets ({batchErrors.length}):</div>
          {batchErrors.map((be) => (
            <div key={be.url} className="font-mono">
              {be.url} — {be.error}
            </div>
          ))}
        </div>
      )}

      {scanning && (
        <ScanStageTracker
          title="Executing LinkShield Investigation Pipeline"
          stages={LINKSHIELD_STAGES}
          activeStageIndex={activeStage}
          accent="amber"
        />
      )}

      {completedScans.length > 1 && (
        <div className="rounded-[3px] border border-amber-500/35 bg-amber-500/8 p-4 space-y-2.5">
          <div className="text-xs font-semibold text-amber-700 dark:text-amber-400">
            Batch URL Investigation Complete ({completedScans.length} URLs)
          </div>
          <div className="divide-y divide-zinc-200 dark:divide-[#242429]">
            {completedScans.map((s) => (
              <div
                key={s.id}
                onClick={() => navigate(`/scans/${s.id}`)}
                className="py-2.5 flex items-center justify-between gap-3 cursor-pointer hover:opacity-80 text-xs"
              >
                <span className="font-mono truncate">{s.target}</span>
                <RiskIndicator level={s.riskLevel} compact />
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Open Investigation Capabilities Grid (not boxed cards) */}
      <section className="pt-2 space-y-4">
        <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
          LinkShield Investigation Capabilities
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-5 border-t border-b border-zinc-200 dark:border-[#242429] py-5">
          {CAPABILITIES.map((cap) => {
            const Icon = cap.icon;
            return (
              <div key={cap.title} className="space-y-1.5">
                <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  <Icon className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                  <span>{cap.title}</span>
                </div>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  {cap.detail}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Recent URL Investigations */}
      <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] flex items-center justify-between">
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
            Recent URL Investigations
          </h3>
          <span className="text-xs font-mono text-zinc-500">
            {recentUrls.length} shown
          </span>
        </div>
        {recentUrls.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-500">
            No URL investigations recorded yet. Submit a target above to inspect domain telemetry, TLS posture, and phishing signals.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                  <th className="py-2.5 px-4 font-medium">Scan ID</th>
                  <th className="py-2.5 px-4 font-medium">Normalized URL</th>
                  <th className="py-2.5 px-4 font-medium">Domain</th>
                  <th className="py-2.5 px-4 font-medium">Transport</th>
                  <th className="py-2.5 px-4 font-medium">Risk</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {recentUrls.map((s) => (
                  <tr
                    key={s.id}
                    onClick={() => navigate(`/scans/${s.id}`)}
                    className="hover:bg-zinc-50 dark:hover:bg-[#17171A] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-4 font-mono text-zinc-500 whitespace-nowrap">
                      {s.id}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[260px] truncate">
                      {s.target}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-600 dark:text-zinc-300">
                      {s.targetSecondary}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-600 dark:text-zinc-300">
                      {s.urlDetails?.tlsInfo?.httpsUsed ? 'HTTPS' : 'HTTP'}
                    </td>
                    <td className="py-2.5 px-4">
                      <RiskIndicator level={s.riskLevel} compact />
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-zinc-500 whitespace-nowrap">
                      {s.urlDetails?.networkOutcome === 'ssrf_policy_blocked'
                        ? 'Blocked'
                        : s.scanStatus === 'completed_with_limitations'
                          ? 'Limited'
                          : 'Completed'}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                      {formatDateTime(s.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
