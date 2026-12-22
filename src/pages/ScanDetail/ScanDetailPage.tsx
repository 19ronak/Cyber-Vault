import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Download,
  ExternalLink,
  FileSearch,
  Globe,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
  Trash2,
} from 'lucide-react';
import { api } from '../../services/api';
import type { ScanRecord } from '../../types/security';
import { RiskIndicator } from '../../components/RiskIndicator';
import { PlainExplanationPanel } from '../../components/PlainExplanationPanel';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { useNotifications } from '../../context/NotificationContext';
import {
  formatBytes,
  formatDateTime,
  formatDnsStatus,
  formatNetworkOutcome,
  formatRedirectClassification,
  formatRedirectStatus,
  formatThreatIntelStatus,
  formatTlsStatus,
  getAssessmentStyle,
  getRiskStyle,
  getSeverityStyle,
} from '../../utils/format';

function formatScanStatus(status: ScanRecord['scanStatus']): string {
  switch (status) {
    case 'completed_with_limitations':
      return 'Completed with Limitations';
    case 'failed':
      return 'Inspection Failed';
    default:
      return 'Completed';
  }
}

export function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { refreshNotifications, pushToast } = useNotifications();
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [expandedFindings, setExpandedFindings] = useState<Record<string, boolean>>({});
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [rescanning, setRescanning] = useState(false);

  const loadScan = async (scanId: string) => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getScan(scanId);
      setScan(data.scan);
      const initialExpanded: Record<string, boolean> = {};
      (data.scan.findings || []).forEach((f, idx) => {
        if (idx < 3 || f.severity === 'critical' || f.severity === 'high') {
          initialExpanded[f.id] = true;
        }
      });
      setExpandedFindings(initialExpanded);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (id) void loadScan(id);
  }, [id]);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleRescan = async () => {
    if (!scan) return;
    setRescanning(true);
    try {
      const res =
        scan.module === 'file'
          ? await api.rescanFile(scan.id, true)
          : await api.rescanUrl(scan.id);
      void refreshNotifications(true);
      navigate(`/scans/${res.scan.id}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRescanning(false);
    }
  };

  const handleDelete = async () => {
    if (!scan) return;
    try {
      await api.deleteScan(scan.id);
      void refreshNotifications(false);
      pushToast({
        title: 'Investigation record deleted',
        message: `Removed ${scan.target} from history.`,
        severity: 'info',
      });
      navigate(scan.module === 'file' ? '/filesentry' : '/linkshield');
    } catch (err) {
      setError((err as Error).message);
      setConfirmDelete(false);
    }
  };

  const toggleFinding = (findingId: string) => {
    setExpandedFindings((prev) => ({
      ...prev,
      [findingId]: !prev[findingId],
    }));
  };

  if (loading) {
    return (
      <div className="space-y-5">
        <div className="h-36 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
        <div className="h-72 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] animate-pulse" />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-[3px] border border-red-500/35 bg-red-500/10 p-6 text-xs text-red-600 dark:text-red-400">
        <div className="font-semibold text-sm">Unable to load investigation report</div>
        <div className="mt-1">{error || 'Scan record not found.'}</div>
        <Link
          to="/history"
          className="inline-block mt-4 px-3.5 py-2 rounded-[2px] bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950 text-xs font-medium"
        >
          Return to Scan History
        </Link>
      </div>
    );
  }

  const isFile = scan.module === 'file';
  const fd = scan.fileDetails;
  const ud = scan.urlDetails;
  const riskStyle = getRiskStyle(scan.riskLevel);
  const limitations = scan.limitations || [];
  const findings = scan.findings || [];
  const stages = scan.stages || [];
  const threatIntel = scan.threatIntel || [];
  const evidenceCounts = scan.evidenceCounts || {
    totalEvidenceFindings: findings.length,
    riskContributingFindings: findings.filter(
      (f) => f.severity !== 'info' && (f.riskContribution ?? 0) > 0
    ).length,
    informationalFindings: findings.filter(
      (f) => f.severity === 'info' || (f.riskContribution ?? 0) <= 0
    ).length,
    criticalFindings: findings.filter((f) => f.severity === 'critical').length,
    highFindings: findings.filter((f) => f.severity === 'high').length,
    mediumFindings: findings.filter((f) => f.severity === 'medium').length,
    lowFindings: findings.filter((f) => f.severity === 'low').length,
    confirmedThreatIntelMatches: threatIntel.filter((t) => t.status === 'malicious').length,
  };

  return (
    <div className="space-y-8">
      {/* Investigation Header & Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div className="flex items-start gap-3 min-w-0">
          <Link
            to={isFile ? '/filesentry' : '/linkshield'}
            className="p-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F] shrink-0"
            aria-label="Back to workspace"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              {isFile ? (
                <FileSearch className="w-3.5 h-3.5 text-lime-600 dark:text-lime-400" />
              ) : (
                <Globe className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
              )}
              <span
                className={
                  isFile
                    ? 'text-lime-700 dark:text-lime-400 font-semibold'
                    : 'text-amber-700 dark:text-amber-400 font-semibold'
                }
              >
                {isFile ? 'FILESENTRY INVESTIGATION' : 'LINKSHIELD INVESTIGATION'}
              </span>
              <span className="text-zinc-400" aria-hidden="true">·</span>
              <span className="text-zinc-500">{scan.id}</span>
            </div>
            <h2 className="mt-1.5 text-lg sm:text-xl font-display font-bold text-zinc-950 dark:text-white break-all">
              {scan.target}
            </h2>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {isFile && fd?.sha256 && (
            <button
              type="button"
              onClick={() => handleCopy('sha256', fd.sha256)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F] whitespace-nowrap cursor-pointer"
            >
              {copiedKey === 'sha256' ? (
                <Check className="w-3.5 h-3.5 text-lime-500" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedKey === 'sha256' ? 'Copied SHA-256' : 'Copy SHA-256'}</span>
            </button>
          )}

          {!isFile && ud?.normalizedUrl && (
            <button
              type="button"
              onClick={() => handleCopy('url', ud.normalizedUrl)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F] whitespace-nowrap cursor-pointer"
            >
              {copiedKey === 'url' ? (
                <Check className="w-3.5 h-3.5 text-lime-500" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedKey === 'url' ? 'Copied URL' : 'Copy URL'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleRescan}
            disabled={rescanning}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F] disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
            <span>{rescanning ? 'Rescanning...' : 'Rescan'}</span>
          </button>

          <a
            href={api.getReportPdfUrl(scan.id)}
            download
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 hover:bg-zinc-800 dark:hover:bg-lime-300 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>PDF Report</span>
          </a>

          <button
            type="button"
            onClick={() => setConfirmDelete(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-red-500/35 text-red-600 dark:text-red-400 hover:bg-red-500/10 text-xs font-medium whitespace-nowrap cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Delete</span>
          </button>
        </div>
      </div>

      {/* OVERALL SECURITY ASSESSMENT PANEL */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-zinc-200 dark:divide-[#242429]">
          <div className="lg:col-span-8 p-6 space-y-3.5">
            <div className="flex flex-wrap items-center gap-2.5">
              {(() => {
                const ast = getAssessmentStyle(scan.finalAssessment);
                return (
                  <span
                    className={`px-2.5 py-0.5 rounded-[2px] border font-mono font-semibold uppercase text-[11px] ${ast.bg} ${ast.border} ${ast.text}`}
                  >
                    {ast.label}
                  </span>
                );
              })()}
              <RiskIndicator level={scan.riskLevel} />
              <span
                className={`px-2 py-0.5 rounded-[2px] border font-mono text-[11px] ${
                  scan.scanStatus === 'failed'
                    ? 'border-red-500/35 bg-red-500/10 text-red-600 dark:text-red-400'
                    : scan.scanStatus === 'completed_with_limitations'
                      ? 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                      : 'border-zinc-200 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#17171A] text-zinc-600 dark:text-zinc-300'
                }`}
              >
                {formatScanStatus(scan.scanStatus)}
              </span>
              <span className="text-xs font-mono text-zinc-500 dark:text-zinc-400">
                {formatDateTime(scan.createdAt)} · {scan.durationMs} ms
              </span>
            </div>
            <p className="text-sm text-zinc-800 dark:text-zinc-200 leading-relaxed">
              {scan.summary}
            </p>
            {scan.contextualAssessment && (
              <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300">
                <p>{scan.contextualAssessment}</p>
                {scan.scoringNotes && scan.scoringNotes.length > 0 && (
                  <ul className="list-disc list-inside text-[11px] text-zinc-500 dark:text-zinc-400 space-y-0.5">
                    {scan.scoringNotes.map((note) => (
                      <li key={note}>{note}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            <p className="text-[11px] font-mono text-zinc-500">
              Disclaimer: CyberVault reports observable static, structural, and telemetry signals. Absence of findings does not guarantee an asset is malware-free or trustworthy.
            </p>
          </div>

          <div className="lg:col-span-4 p-6 bg-zinc-50 dark:bg-[#0D0D0F] flex flex-col justify-center space-y-3">
            <div className="flex items-baseline justify-between">
              <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400">
                Composite Signal Score
              </span>
              <span className="text-2xl font-mono font-bold tabular-nums text-zinc-950 dark:text-white">
                {scan.riskScore}
                <span className="text-xs font-normal text-zinc-500"> / 100</span>
              </span>
            </div>
            <div className="h-2 w-full bg-zinc-200 dark:bg-[#1C1C21] overflow-hidden">
              <div
                className={`h-full transition-all ${riskStyle.bar}`}
                style={{ width: `${Math.max(4, scan.riskScore)}%` }}
              />
            </div>
            <div className="text-[11px] font-mono text-zinc-500 leading-relaxed">
              {evidenceCounts.riskContributingFindings} risk-contributing ·{' '}
              {evidenceCounts.informationalFindings} informational (+0 pts) ·{' '}
              {evidenceCounts.totalEvidenceFindings} total evidence
            </div>
          </div>
        </div>

        {/* Explicit Evidence Counts Breakdown Strip */}
        <div className="border-t border-zinc-200 dark:border-[#242429] bg-zinc-50/70 dark:bg-[#0B0B0D] px-5 py-3.5 space-y-2">
          <div className="grid grid-cols-4 sm:grid-cols-8 gap-3 text-[11px] font-mono">
            {[
              ['Total Evidence', evidenceCounts.totalEvidenceFindings, 'text-zinc-950 dark:text-white'],
              ['Risk-Contrib.', evidenceCounts.riskContributingFindings, 'text-amber-700 dark:text-amber-400'],
              ['Info (+0 pts)', evidenceCounts.informationalFindings, 'text-zinc-500 dark:text-zinc-400'],
              ['Critical', evidenceCounts.criticalFindings, evidenceCounts.criticalFindings > 0 ? 'text-red-600 dark:text-red-400' : 'text-zinc-400'],
              ['High', evidenceCounts.highFindings, evidenceCounts.highFindings > 0 ? 'text-orange-600 dark:text-orange-400' : 'text-zinc-400'],
              ['Medium', evidenceCounts.mediumFindings, evidenceCounts.mediumFindings > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-zinc-400'],
              ['Low', evidenceCounts.lowFindings, evidenceCounts.lowFindings > 0 ? 'text-amber-500 dark:text-amber-300' : 'text-zinc-400'],
              ['TI Matches', evidenceCounts.confirmedThreatIntelMatches, evidenceCounts.confirmedThreatIntelMatches > 0 ? 'text-red-600 dark:text-red-400' : 'text-zinc-400'],
            ].map(([label, val, cls]) => (
              <div key={String(label)}>
                <div className="text-[10px] text-zinc-500 truncate">{label}</div>
                <div className={`text-sm font-semibold tabular-nums ${cls}`}>{val}</div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-zinc-500">
            Total evidence includes both risk-contributing findings (which add points to the 0–100 score) and informational observations (which add +0 pts and document context). Risk bands: 0–9 Minimal, 10–29 Low, 30–54 Medium, 55–79 High, 80–100 Critical.
          </p>
        </div>

      </section>

      {/* MAIN SECURITY FINDINGS (EXPANDABLE) */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between">
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
            Main Security Findings ({findings.length})
          </h3>
          <span className="text-[11px] font-mono text-zinc-500">
            Click finding to expand evidence
          </span>
        </div>

        {findings.length === 0 ? (
          <div className="p-6 text-xs text-zinc-600 dark:text-zinc-400">
            No suspicious indicators were observed across the executed inspection checks.
          </div>
        ) : (
          <div className="divide-y divide-zinc-200 dark:divide-[#222227]">
            {findings.map((f) => {
              const sev = getSeverityStyle(f.severity);
              const isOpen = Boolean(expandedFindings[f.id]);
              return (
                <div key={f.id}>
                  <button
                    type="button"
                    onClick={() => toggleFinding(f.id)}
                    className="w-full text-left px-5 py-3.5 hover:bg-zinc-50 dark:hover:bg-[#17171A] flex items-center justify-between gap-4 transition-colors cursor-pointer"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      {isOpen ? (
                        <ChevronDown className="w-4 h-4 text-zinc-400 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-zinc-400 shrink-0" />
                      )}
                      <ShieldAlert className={`w-4 h-4 shrink-0 ${sev.text}`} />
                      <span className="text-xs sm:text-sm font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {f.name}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-xs">
                      <span className="hidden md:inline text-zinc-500">{f.category}</span>
                      <span className="hidden sm:inline font-mono text-[11px] text-zinc-500">
                        {f.severity !== 'info' && typeof f.riskContribution === 'number' && f.riskContribution > 0
                          ? `+${f.riskContribution} pts`
                          : 'Informational (+0)'}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-[2px] border font-mono uppercase text-[10px] ${sev.bg} ${sev.border} ${sev.text}`}
                      >
                        {f.severity}
                      </span>
                    </div>
                  </button>

                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        initial={{ opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        transition={{ duration: 0.14 }}
                        className="px-5 pb-4 pt-1 pl-12 space-y-3 bg-zinc-50/50 dark:bg-[#0D0D0F]/60 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-zinc-500">
                          <span>Confidence: {f.confidence || 'medium'}</span>
                          <span aria-hidden="true">·</span>
                          <span>
                            Score Impact:{' '}
                            {f.severity !== 'info' && typeof f.riskContribution === 'number' && f.riskContribution > 0
                              ? `+${f.riskContribution} pts`
                              : 'Informational (+0 pts)'}
                          </span>
                          {f.sourceLocation && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>Location: {f.sourceLocation}</span>
                            </>
                          )}
                          {f.detectionSource && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>Source: {f.detectionSource}</span>
                            </>
                          )}
                        </div>
                        <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed">
                          {f.explanation}
                        </p>
                        {f.mitigatingContext && (
                          <div className="p-2.5 rounded-[2px] border border-sky-500/30 bg-sky-500/8 text-[11px] text-sky-800 dark:text-sky-200">
                            Mitigating Context: {f.mitigatingContext}
                          </div>
                        )}
                        {f.matchedSnippet && (
                          <div>
                            <div className="font-mono text-[11px] text-zinc-500 mb-1">
                              Matched Snippet (Safely Truncated)
                            </div>
                            <div className="p-2 rounded-[2px] bg-white dark:bg-[#070708] border border-zinc-200 dark:border-[#242429] font-mono text-[11px] text-zinc-900 dark:text-zinc-200 break-words">
                              {f.matchedSnippet}
                            </div>
                          </div>
                        )}
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-zinc-200 dark:border-[#242429]">
                          <div>
                            <div className="font-mono text-[11px] text-zinc-500 mb-1">
                              Evidence
                            </div>
                            <div className="p-2 rounded-[2px] bg-white dark:bg-[#070708] border border-zinc-200 dark:border-[#242429] font-mono text-[11px] text-zinc-900 dark:text-zinc-200 break-all">
                              {f.evidence}
                            </div>
                          </div>
                          <div>
                            <div className="font-mono text-[11px] text-zinc-500 mb-1">
                              Why It Matters
                            </div>
                            <div className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
                              {f.whyItMatters}
                            </div>
                          </div>
                          <div>
                            <div className="font-mono text-[11px] text-zinc-500 mb-1">
                              Recommended Action
                            </div>
                            <div className="text-zinc-800 dark:text-zinc-200 leading-relaxed">
                              {f.recommendedAction}
                            </div>
                          </div>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* PLAIN-LANGUAGE EXPLANATION & TAILORED RECOMMENDATIONS */}
      {scan.plainExplanation && (
        <PlainExplanationPanel explanation={scan.plainExplanation} module={scan.module} />
      )}

      {/* INSPECTION LIMITATIONS & SCANNER COVERAGE */}
      {limitations.length > 0 && (
        <section className="rounded-[3px] border border-amber-500/35 bg-amber-500/8 p-5 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-amber-800 dark:text-amber-300">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>Investigation Limitations &amp; Scanner Coverage ({limitations.length})</span>
          </div>
          <ul className="space-y-1.5 text-xs text-amber-900 dark:text-amber-200/90 list-disc pl-5">
            {limitations.map((item) => (
              <li key={item} className="leading-relaxed">
                {item}
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* COLLAPSIBLE TECHNICAL DETAILS & FORENSICS */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <button
          type="button"
          onClick={() => setShowTechDetails((v) => !v)}
          className="w-full px-5 py-4 flex flex-wrap items-center justify-between gap-3 text-left hover:bg-zinc-50 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            {showTechDetails ? (
              <ChevronDown className="w-4 h-4 text-zinc-500 shrink-0" />
            ) : (
              <ChevronRight className="w-4 h-4 text-zinc-500 shrink-0" />
            )}
            <div className="min-w-0">
              <div className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                Technical Details &amp; Forensics
              </div>
              <div className="text-[11px] font-mono text-zinc-500 truncate">
                {isFile
                  ? [
                      fd?.detectedType,
                      fd?.sizeBytes != null ? formatBytes(fd.sizeBytes) : null,
                      fd?.sha256 ? `SHA-256 ${fd.sha256.slice(0, 12)}…` : null,
                      `${stages.length} pipeline stages`,
                    ]
                      .filter(Boolean)
                      .join(' · ')
                  : [
                      ud?.protocol?.replace(':', '').toUpperCase(),
                      ud?.domainClassificationLabel || ud?.domain,
                      `${stages.length} pipeline stages`,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
              </div>
            </div>
          </div>
          <span className="font-mono text-xs text-zinc-500 shrink-0">
            {showTechDetails ? 'Collapse' : 'Expand'}
          </span>
        </button>

        {showTechDetails && (
          <div className="border-t border-zinc-200 dark:border-[#242429] p-5 space-y-6 bg-zinc-50/40 dark:bg-[#0A0A0C]">
            {/* Pipeline Trace Strip */}
            {stages.length > 0 && (
              <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
                <div className="px-4 py-2.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-display font-semibold text-zinc-900 dark:text-white">
                    Execution Pipeline Trace ({stages.length} stages)
                  </span>
                  <span className="text-[10px] font-mono text-zinc-500">
                    0 ms = sub-millisecond operation rounded to nearest ms
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-px bg-zinc-200 dark:bg-[#242429]">
                  {stages.map((st, idx) => (
                    <div key={`${st.name}-${idx}`} className="p-3 text-[11px] bg-zinc-50/95 dark:bg-[#0D0D0F]">
                      <div className="flex items-center justify-between gap-1 font-mono">
                        <span className="text-zinc-400">{String(idx + 1).padStart(2, '0')}</span>
                        <span
                          className={
                            st.status === 'failed'
                              ? 'text-red-500'
                              : st.status === 'warning'
                                ? 'text-amber-500'
                                : st.status === 'unavailable' || st.status === 'skipped' || st.status === 'pending'
                                  ? 'text-zinc-500'
                                  : 'text-lime-600 dark:text-lime-400'
                          }
                        >
                          {st.status}
                        </span>
                      </div>
                      <div
                        className="mt-1 font-medium text-zinc-800 dark:text-zinc-200 truncate"
                        title={`${st.name} — ${st.detail}`}
                      >
                        {st.name.replace(/^\d{2}\s+/, '')}
                      </div>
                      {typeof st.durationMs === 'number' && (
                        <div className="mt-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
                          {st.durationMs} ms
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

      {/* ==================== FILESENTRY STRUCTURED REPORT ==================== */}
      {isFile && fd && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* 1. File Identity & Signature Validation */}
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] flex flex-col">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  File Identity &amp; Signature Validation
                </h3>
                <span className="font-mono text-[11px] uppercase text-zinc-500">
                  {fd.signatureMatch}
                </span>
              </div>
              <div className="p-5 space-y-4 flex-1">
                <dl className="grid grid-cols-2 gap-4 text-xs">
                  <div className="col-span-2">
                    <dt className="text-zinc-500">Original Filename</dt>
                    <dd className="mt-0.5 font-mono font-medium text-zinc-950 dark:text-white break-all">
                      {fd.originalFilename}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">File Size</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {formatBytes(fd.sizeBytes)} ({fd.sizeBytes.toLocaleString()} B)
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Detected Format</dt>
                    <dd className="mt-0.5 text-zinc-900 dark:text-zinc-100">
                      {fd.detectedType}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Detected MIME / Category</dt>
                    <dd className="mt-0.5 font-mono text-zinc-900 dark:text-zinc-100 break-all">
                      {fd.detectedMime} · {fd.fileCategory}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Leading Magic Bytes</dt>
                    <dd className="mt-0.5 font-mono text-zinc-900 dark:text-zinc-100">
                      {fd.magicBytesHex?.slice(0, 24) || 'None'}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-zinc-500">Encryption / Password Protection</dt>
                    <dd
                      className={`mt-0.5 font-mono ${
                        fd.isPasswordProtected
                          ? 'text-amber-600 dark:text-amber-400 font-semibold'
                          : 'text-zinc-900 dark:text-zinc-100'
                      }`}
                    >
                      {fd.isPasswordProtected
                        ? 'Password-protected or encrypted content detected (inner inspection limited)'
                        : 'Not detected'}
                    </dd>
                  </div>
                </dl>

                {/* Entropy Bar */}
                <div className="pt-3 border-t border-zinc-200 dark:border-[#242429] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-zinc-500">Shannon Byte Entropy</span>
                    <span className="font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {fd.entropy} / 8.0 bits/byte
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-zinc-200 dark:bg-[#1C1C21]">
                    <div
                      className={`h-full ${
                        fd.entropy >= 7.4 ? 'bg-amber-500' : 'bg-lime-500'
                      }`}
                      style={{ width: `${Math.min(100, (fd.entropy / 8) * 100)}%` }}
                    />
                  </div>
                  {fd.entropyNote && (
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                      {fd.entropyNote}
                    </p>
                  )}
                </div>

                <div
                  className={`p-3 rounded-[2px] border text-xs ${
                    fd.signatureMatch === 'mismatch'
                      ? 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300'
                      : 'border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-600 dark:text-zinc-400'
                  }`}
                >
                  {fd.signatureDetails}
                </div>
              </div>
            </div>

            {/* 2. Cryptographic Fingerprints */}
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] flex flex-col">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Cryptographic Integrity Fingerprints
                </h3>
              </div>
              <div className="p-5 space-y-4 text-xs flex-1">
                <div>
                  <div className="flex items-center justify-between text-zinc-500 mb-1">
                    <span className="font-medium text-zinc-800 dark:text-zinc-200">
                      SHA-256 (Primary Fingerprint)
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('hash256', fd.sha256)}
                      className="font-mono text-lime-700 dark:text-lime-400 hover:underline cursor-pointer"
                    >
                      {copiedKey === 'hash256' ? 'Copied' : 'Copy SHA-256'}
                    </button>
                  </div>
                  <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] font-mono text-[11px] break-all text-zinc-950 dark:text-zinc-100">
                    {fd.sha256}
                  </div>
                </div>

                <div>
                  <div className="text-zinc-500 mb-1">SHA-1 (Legacy Reference)</div>
                  <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] font-mono text-[11px] break-all text-zinc-700 dark:text-zinc-300">
                    {fd.sha1}
                  </div>
                </div>

                <div>
                  <div className="text-zinc-500 mb-1">MD5 (Legacy Reference)</div>
                  <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] font-mono text-[11px] break-all text-zinc-700 dark:text-zinc-300">
                    {fd.md5}
                  </div>
                </div>

                <p className="text-[11px] text-zinc-500 leading-relaxed pt-1">
                  MD5 and SHA-1 are computed solely for compatibility with historical threat feeds and are not collision-resistant security guarantees.
                </p>
              </div>
            </div>

            {/* 3. Metadata Findings */}
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Metadata Findings
                </h3>
              </div>
              <div className="p-5 space-y-3 text-xs">
                {fd.metadataLimitation && (
                  <div className="p-2.5 rounded-[2px] border border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300">
                    {fd.metadataLimitation}
                  </div>
                )}
                {!fd.metadata || Object.keys(fd.metadata).length === 0 ? (
                  <p className="text-zinc-500">
                    No embedded document or EXIF metadata attributes were extracted from this artifact.
                  </p>
                ) : (
                  <dl className="divide-y divide-zinc-200 dark:divide-[#222227]">
                    {Object.entries(fd.metadata).map(([k, v]) => (
                      <div key={k} className="py-2 flex items-start justify-between gap-4">
                        <dt className="text-zinc-500 shrink-0">{k}</dt>
                        <dd className="font-mono text-right text-zinc-900 dark:text-zinc-100 break-all">
                          {Array.isArray(v) ? v.join(', ') : String(v)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                )}
                {((fd.embeddedAttachments?.length ?? 0) > 0 ||
                  fd.pdfSecurityFeatures?.hasEmbeddedFiles) && (
                  <div className="pt-3 border-t border-zinc-200 dark:border-[#242429] space-y-2">
                    <p className="text-[11px] font-mono uppercase tracking-wider text-amber-600 dark:text-amber-400">
                      PDF Embedded Attachments ({fd.embeddedAttachments?.length ?? fd.pdfSecurityFeatures?.embeddedFileCount ?? 1})
                    </p>
                    {(fd.embeddedAttachments || []).map((att, idx) => (
                      <div
                        key={`${att.name}-${idx}`}
                        className="p-2.5 rounded-[2px] border border-amber-500/30 bg-amber-500/5 space-y-1 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-zinc-900 dark:text-zinc-100 break-all">
                            {att.name}
                          </span>
                          <span className="uppercase text-[10px] text-amber-700 dark:text-amber-300">
                            {att.inspectionStatus}
                          </span>
                        </div>
                        <div className="text-zinc-500">
                          MIME: {att.subtypeMime || 'Unknown'} · Size:{' '}
                          {att.extractedSizeBytes !== null
                            ? `${att.extractedSizeBytes.toLocaleString()} B`
                            : att.declaredSizeBytes !== null
                              ? `${att.declaredSizeBytes.toLocaleString()} B declared`
                              : 'Unknown'}
                        </div>
                        {att.sha256 && (
                          <div className="text-zinc-600 dark:text-zinc-400 break-all">
                            SHA-256: {att.sha256}
                          </div>
                        )}
                        <div className="font-sans text-[11px] text-zinc-600 dark:text-zinc-400">
                          {att.note}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* 4. Suspicious Characteristics & Archive Analysis */}
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  {fd.archiveSummary?.isArchive
                    ? 'Archive Analysis & Characteristics'
                    : 'Suspicious Characteristics Matrix'}
                </h3>
              </div>
              <div className="p-5 space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  {[
                    ['Double Extension', Boolean(fd.characteristics?.hasDoubleExtension)],
                    ['Executable Binary', Boolean(fd.characteristics?.isExecutable)],
                    ['Macro Indicators', Boolean(fd.characteristics?.hasMacros)],
                    ['Embedded Scripts', Boolean(fd.characteristics?.hasEmbeddedScripts)],
                  ].map(([label, flag]) => (
                    <div
                      key={String(label)}
                      className="px-3 py-2 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between"
                    >
                      <span className="text-zinc-600 dark:text-zinc-400">{label}</span>
                      <span
                        className={`font-mono font-semibold ${
                          flag ? 'text-orange-600 dark:text-orange-400' : 'text-zinc-500'
                        }`}
                      >
                        {flag ? 'YES' : 'NO'}
                      </span>
                    </div>
                  ))}
                </div>

                {fd.archiveSummary?.isArchive && (
                  <div className="space-y-3 pt-2 border-t border-zinc-200 dark:border-[#242429]">
                    <div className="grid grid-cols-3 gap-2 font-mono">
                      <div>
                        <div className="text-zinc-500 text-[11px]">Entries</div>
                        <div className="font-semibold">{fd.archiveSummary.totalEntries}</div>
                      </div>
                      <div>
                        <div className="text-zinc-500 text-[11px]">Uncompressed</div>
                        <div className="font-semibold">
                          {formatBytes(fd.archiveSummary.totalUncompressedBytes)}
                        </div>
                      </div>
                      <div>
                        <div className="text-zinc-500 text-[11px]">Max Ratio</div>
                        <div className="font-semibold">
                          {fd.archiveSummary.maxCompressionRatio}:1
                        </div>
                      </div>
                    </div>
                    {fd.archiveSummary.limitation && (
                      <p className="text-amber-700 dark:text-amber-400">
                        {fd.archiveSummary.limitation}
                      </p>
                    )}
                    {fd.archiveSummary.entries.length > 0 && (
                      <div className="max-h-44 overflow-y-auto border border-zinc-200 dark:border-[#242429] rounded-[2px]">
                        <table className="w-full text-left text-[11px]">
                          <thead className="bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                            <tr>
                              <th className="py-1.5 px-2.5">Archive Entry</th>
                              <th className="py-1.5 px-2.5 text-right">Size</th>
                              <th className="py-1.5 px-2.5">Assessment</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                            {fd.archiveSummary.entries.map((e, i) => (
                              <tr key={`${e.name}_${i}`}>
                                <td className="py-1.5 px-2.5 font-mono truncate max-w-[180px]">
                                  {e.name}
                                </td>
                                <td className="py-1.5 px-2.5 font-mono text-right tabular-nums">
                                  {formatBytes(e.size)}
                                </td>
                                <td className="py-1.5 px-2.5 text-orange-600 dark:text-orange-400">
                                  {e.suspiciousReasons?.join(', ') ||
                                    (e.isEncrypted ? 'Encrypted entry' : 'Normal')}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}

                {(fd.characteristics?.embeddedUrls?.length ?? 0) > 0 && (
                  <div className="pt-2 border-t border-zinc-200 dark:border-[#242429]">
                    <div className="font-medium text-zinc-800 dark:text-zinc-200 mb-1">
                      Embedded URLs ({fd.characteristics.embeddedUrls.length})
                    </div>
                    <ul className="space-y-1 font-mono text-[11px] text-zinc-500 max-h-28 overflow-y-auto">
                      {fd.characteristics.embeddedUrls.map((u) => (
                        <li key={u} className="truncate">
                          {u}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* 5. Content Analysis & Embedded URLs (inspected via LinkShield) */}
          {fd.contentAnalysis && (
            <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Content Analysis &amp; Embedded URLs
                </h3>
                <span className="font-mono text-[11px] uppercase text-zinc-500">
                  {fd.contentAnalysis.extractionStatus.replace(/_/g, ' ')} · {fd.contentAnalysis.extractorUsed}
                </span>
              </div>
              <div className="p-5 space-y-5 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                    <div className="text-[10px] text-zinc-500 uppercase">Words</div>
                    <div className="mt-1 text-sm font-semibold tabular-nums text-zinc-950 dark:text-white">
                      {fd.contentAnalysis.wordCount.toLocaleString()}
                    </div>
                  </div>
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                    <div className="text-[10px] text-zinc-500 uppercase">Lines</div>
                    <div className="mt-1 text-sm font-semibold tabular-nums text-zinc-950 dark:text-white">
                      {fd.contentAnalysis.lineCount.toLocaleString()}
                    </div>
                  </div>
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                    <div className="text-[10px] text-zinc-500 uppercase">Pages</div>
                    <div className="mt-1 text-sm font-semibold tabular-nums text-zinc-950 dark:text-white">
                      {fd.contentAnalysis.pageCount ?? '—'}
                    </div>
                  </div>
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
                    <div className="text-[10px] text-zinc-500 uppercase">URLs Found</div>
                    <div className="mt-1 text-sm font-semibold tabular-nums text-zinc-950 dark:text-white">
                      {fd.contentAnalysis.extractedUrls.length}
                    </div>
                  </div>
                </div>

                <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  {fd.contentAnalysis.summary}
                </p>

                {fd.contentAnalysis.mitigatingContext &&
                  fd.contentAnalysis.mitigatingContext.length > 0 && (
                    <div className="p-4 rounded-[2px] border border-sky-500/35 bg-sky-500/8 space-y-2">
                      <div className="font-semibold text-sky-900 dark:text-sky-300">
                        Contextual / Mitigating Signals Detected ({fd.contentAnalysis.mitigatingContext.length})
                      </div>
                      <p className="text-[11px] text-sky-800/90 dark:text-sky-200/80">
                        This document contains language indicating educational, training, or simulated test context. Suspicious evidence is retained below for transparent review and is not silently suppressed.
                      </p>
                      <ul className="space-y-1.5 text-[11px] text-sky-950 dark:text-sky-100">
                        {fd.contentAnalysis.mitigatingContext.map((mc, i) => (
                          <li key={`${mc.type}-${i}`} className="leading-relaxed">
                            <span className="font-semibold">{mc.label}:</span> {mc.explanation}{' '}
                            <span className="font-mono text-sky-700 dark:text-sky-300">
                              (Matched: {mc.matchedPhrases.join(', ')})
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                {fd.contentAnalysis.ocrNote && (
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-[11px] text-zinc-500">
                    OCR Status: {fd.contentAnalysis.ocrNote}
                  </div>
                )}

                {fd.contentAnalysis.indicators.length > 0 && (
                  <div className="space-y-2.5">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                      Suspicious Content Indicators ({fd.contentAnalysis.indicators.length})
                    </div>
                    <div className="space-y-2">
                      {fd.contentAnalysis.indicators.map((ind) => {
                        const sev = getSeverityStyle(ind.severity);
                        return (
                          <div
                            key={ind.id}
                            className="p-3.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50/70 dark:bg-[#0D0D0F] space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                                  {ind.label}
                                </span>
                                {ind.sourceLocation && (
                                  <span className="font-mono text-[10px] text-zinc-500">
                                    {ind.sourceLocation}
                                  </span>
                                )}
                              </div>
                              <span className={`px-2 py-0.5 rounded-[2px] border font-mono text-[10px] uppercase ${sev.bg} ${sev.border} ${sev.text}`}>
                                {ind.severity}
                              </span>
                            </div>
                            <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                              {ind.explanation}
                            </p>
                            {ind.mitigatingContext && (
                              <p className="text-[11px] text-sky-700 dark:text-sky-300">
                                Context Note: {ind.mitigatingContext}
                              </p>
                            )}
                            {ind.snippet && (
                              <div className="p-2 rounded-[2px] bg-white dark:bg-[#070708] border border-zinc-200 dark:border-[#242429] font-mono text-[11px] text-zinc-800 dark:text-zinc-200 break-words">
                                {ind.snippet}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {fd.contentAnalysis.extractedUrls.length > 0 && (
                  <div className="space-y-2">
                    <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                      Extracted URLs Inspected via LinkShield ({fd.contentAnalysis.extractedUrls.length})
                    </div>
                    <div className="overflow-x-auto border border-zinc-200 dark:border-[#242429] rounded-[2px]">
                      <table className="w-full text-left text-[11px]">
                        <thead className="bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                          <tr>
                            <th className="py-2 px-3">Extracted URL (Non-clickable)</th>
                            <th className="py-2 px-3">Source</th>
                            <th className="py-2 px-3">Assessment</th>
                            <th className="py-2 px-3">Signals</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                          {fd.contentAnalysis.extractedUrls.map((u, idx) => {
                            const ast = getAssessmentStyle(u.finalAssessment);
                            return (
                              <tr key={`${u.normalizedUrl}-${idx}`}>
                                <td className="py-2 px-3 font-mono max-w-[300px] break-all text-zinc-900 dark:text-zinc-100">
                                  <div>{u.normalizedUrl}</div>
                                  {u.domainClassification && u.domainClassification !== 'public_domain' && (
                                    <div className="text-[10px] text-sky-700 dark:text-sky-300 mt-0.5">
                                      {u.domainClassification.replace(/_/g, ' ')}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2 px-3 font-mono text-zinc-500 whitespace-nowrap">
                                  {u.source}
                                </td>
                                <td className="py-2 px-3 whitespace-nowrap">
                                  <span className={`px-1.5 py-0.5 rounded-[2px] border font-mono text-[10px] uppercase ${ast.bg} ${ast.border} ${ast.text}`}>
                                    {ast.label} · {u.riskScore}
                                  </span>
                                </td>
                                <td className="py-2 px-3 text-zinc-600 dark:text-zinc-400 space-y-1">
                                  <div>
                                    {u.indicators.length > 0
                                      ? u.indicators.slice(0, 2).join('; ')
                                      : 'No suspicious URL patterns'}
                                  </div>
                                  {u.redirectParameters && u.redirectParameters.length > 0 && (
                                    <div className="flex flex-wrap gap-1">
                                      {u.redirectParameters.map((rp, rIdx) => {
                                        const cls = formatRedirectClassification(rp.classification);
                                        return (
                                          <span
                                            key={`${rp.paramName}-${rIdx}`}
                                            className={`px-1.5 py-0.5 rounded-[2px] border font-mono text-[10px] ${cls.colorClass}`}
                                          >
                                            {rp.paramName}: {cls.label}
                                          </span>
                                        );
                                      })}
                                    </div>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* 6. Malware Inspection (ClamAV & YARA) */}
          {fd.malwareInspection && (
            <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                    Malware &amp; Pattern-Based Analysis
                  </h3>
                  <p className="text-[11px] text-zinc-500">
                    ClamAV engine status and built-in JS pattern matcher (not native YARA unless installed)
                  </p>
                </div>
                <span className="font-mono text-[11px] text-zinc-500">
                  {fd.malwareInspection.malwareConfirmed
                    ? 'MALWARE CONFIRMED'
                    : fd.malwareInspection.testSignatureDetected
                      ? 'TEST SIGNATURE'
                      : fd.malwareInspection.clamav.available && fd.malwareInspection.yara.nativeEngineStatus === 'executed'
                        ? 'AV + NATIVE YARA'
                        : fd.malwareInspection.clamav.available
                          ? 'AV + PATTERN MATCHER'
                          : 'PARTIAL COVERAGE'}
                </span>
              </div>
              <div className="p-5 grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
                <div className="p-4 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50/70 dark:bg-[#0D0D0F] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                      ClamAV Antivirus Engine
                    </span>
                    <span
                      className={`font-mono text-[11px] uppercase ${
                        fd.malwareInspection.clamav.status === 'infected'
                          ? 'text-red-500 font-semibold'
                          : fd.malwareInspection.clamav.status === 'clean'
                            ? 'text-lime-700 dark:text-lime-400'
                            : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {fd.malwareInspection.clamav.status}
                    </span>
                  </div>
                  <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                    {fd.malwareInspection.clamav.message}
                  </p>
                  {fd.malwareInspection.clamav.signatureVersion && (
                    <div className="font-mono text-[11px] text-zinc-500">
                      {fd.malwareInspection.clamav.engineVersion || 'ClamAV'} · DB {fd.malwareInspection.clamav.signatureVersion}
                      {fd.malwareInspection.clamav.signatureDate ? ` (${fd.malwareInspection.clamav.signatureDate})` : ''}
                    </div>
                  )}
                </div>

                <div className="p-4 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50/70 dark:bg-[#0D0D0F] space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                      {fd.malwareInspection.yara.executionModeLabel || 'YARA / Pattern Analysis'}
                    </span>
                    <span
                      className={`font-mono text-[11px] uppercase ${
                        fd.malwareInspection.yara.status === 'matched'
                          ? 'text-amber-600 dark:text-amber-400 font-semibold'
                          : fd.malwareInspection.yara.status === 'clean'
                            ? 'text-lime-700 dark:text-lime-400'
                            : 'text-zinc-500'
                      }`}
                    >
                      {fd.malwareInspection.yara.status === 'matched'
                        ? `MATCHED · ${fd.malwareInspection.yara.matches.length}/${fd.malwareInspection.yara.rulesLoaded} rules`
                        : fd.malwareInspection.yara.status === 'error'
                          ? 'ERROR'
                          : `COMPLETED · ${fd.malwareInspection.yara.rulesLoaded} rules checked, ${fd.malwareInspection.yara.matches.length} matches`}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono pt-1">
                    <div className="p-2 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#070708]">
                      <div className="text-[10px] text-zinc-500">Native YARA Binary</div>
                      <div className="text-zinc-900 dark:text-zinc-100 uppercase">
                        {fd.malwareInspection.yara.nativeEngineStatus ||
                          (fd.malwareInspection.yara.nativeBinaryAvailable
                            ? 'executed'
                            : 'unavailable')}
                      </div>
                    </div>
                    <div className="p-2 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#070708]">
                      <div className="text-[10px] text-zinc-500">Built-in JS Matcher</div>
                      <div className="text-zinc-900 dark:text-zinc-100 uppercase">
                        {fd.malwareInspection.yara.builtinMatcherStatus ||
                          (fd.malwareInspection.yara.available ? 'completed' : 'skipped')}
                      </div>
                    </div>
                  </div>
                  <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                    {fd.malwareInspection.yara.message}
                  </p>
                  {fd.malwareInspection.yara.ruleErrors &&
                    fd.malwareInspection.yara.ruleErrors.length > 0 && (
                      <div className="p-2 rounded-[2px] border border-amber-500/35 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300">
                        Rule errors: {fd.malwareInspection.yara.ruleErrors.join('; ')}
                      </div>
                    )}
                  {fd.malwareInspection.yara.matches.length > 0 && (
                    <ul className="space-y-1.5 pt-2 border-t border-zinc-200 dark:border-[#242429]">
                      {fd.malwareInspection.yara.matches.map((m) => (
                        <li key={m.ruleId} className="font-mono text-[11px] text-zinc-800 dark:text-zinc-200">
                          <span className="font-semibold">{m.ruleName}</span>
                          {m.isTestSignature ? ' [TEST SIGNATURE — NOT REAL MALWARE]' : ` [${m.severity.toUpperCase()}]`}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="lg:col-span-2 text-[11px] text-zinc-500 leading-relaxed">
                  {fd.malwareInspection.coverageNote}
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {/* ==================== LINKSHIELD STRUCTURED REPORT ==================== */}
      {!isFile && ud && (
        <div className="space-y-6">
          {/* 1. URL Anatomy + Domain/DNS + TLS */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Submitted URL &amp; Domain Telemetry
                </h3>
                <span className="font-mono text-[11px] text-zinc-500">
                  {ud.protocol} · Port {ud.port}
                </span>
              </div>
              <div className="p-5 space-y-4 text-xs">
                {ud.submittedUrl && ud.submittedUrl !== ud.normalizedUrl && (
                  <div>
                    <div className="text-zinc-500 mb-1">Submitted URL (Original Input)</div>
                    <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] font-mono text-[11px] break-all text-zinc-600 dark:text-zinc-300">
                      {ud.submittedUrl}
                    </div>
                  </div>
                )}
                <div>
                  <div className="text-zinc-500 mb-1">Normalized URL (Non-navigable inspection view)</div>
                  <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] font-mono text-[11px] break-all text-zinc-950 dark:text-zinc-100">
                    {ud.normalizedUrl}
                  </div>
                </div>
                {ud.normalizationNotes && ud.normalizationNotes.length > 0 && (
                  <div className="p-2.5 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-[11px] text-zinc-600 dark:text-zinc-400">
                    Normalization notes: {ud.normalizationNotes.join(' · ')}
                  </div>
                )}

                {ud.networkOutcome && (
                  <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-col gap-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-zinc-500">Network Outcome</span>
                      <span className="font-mono font-medium text-zinc-900 dark:text-zinc-100 text-right">
                        {formatNetworkOutcome(ud.networkOutcome)}
                      </span>
                    </div>
                    {ud.networkOutcomeDetail && (
                      <div className="text-[11px] text-zinc-600 dark:text-zinc-400">
                        {ud.networkOutcomeDetail}
                      </div>
                    )}
                  </div>
                )}

                <dl className="grid grid-cols-2 gap-3">
                  <div>
                    <dt className="text-zinc-500">Parsed Hostname</dt>
                    <dd className="mt-0.5 font-mono text-zinc-900 dark:text-zinc-100 break-all">
                      {ud.unicodeHostname}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Registrable Domain</dt>
                    <dd className="mt-0.5 font-mono text-zinc-900 dark:text-zinc-100">
                      {ud.domain || 'N/A'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Domain Classification</dt>
                    <dd className="mt-0.5 text-zinc-900 dark:text-zinc-100">
                      {ud.domainClassificationLabel ||
                        (ud.domainClassification
                          ? ud.domainClassification.replace(/_/g, ' ')
                          : 'Public domain')}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">DNS Resolution Status</dt>
                    <dd className="mt-0.5 font-mono text-[11px] text-zinc-900 dark:text-zinc-100">
                      {formatDnsStatus(ud.domainInfo?.dnsStatus)}
                      {typeof ud.domainInfo?.durationMs === 'number'
                        ? ` (${ud.domainInfo.durationMs} ms)`
                        : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Domain Age</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {ud.domainInfo?.domainAgeDays !== null &&
                      ud.domainInfo?.domainAgeDays !== undefined
                        ? `${ud.domainInfo.domainAgeDays} days`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Registrar</dt>
                    <dd className="mt-0.5 text-zinc-900 dark:text-zinc-100">
                      {ud.domainInfo?.registrar || 'Unavailable'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Registration / Expiry</dt>
                    <dd className="mt-0.5 font-mono text-[11px] text-zinc-900 dark:text-zinc-100">
                      {ud.domainInfo?.registrationDate
                        ? ud.domainInfo.registrationDate.slice(0, 10)
                        : 'Unavailable'}{' '}
                      /{' '}
                      {ud.domainInfo?.expirationDate
                        ? ud.domainInfo.expirationDate.slice(0, 10)
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Path &amp; Encoding</dt>
                    <dd className="mt-0.5 font-mono text-[11px] text-zinc-900 dark:text-zinc-100 truncate">
                      {ud.path} ({ud.encodedCharCount} encoded)
                    </dd>
                  </div>
                </dl>

                <div className="pt-3 border-t border-zinc-200 dark:border-[#242429] space-y-1.5 font-mono text-[11px]">
                  <div>
                    <span className="text-zinc-500">A Records: </span>
                    <span className="text-zinc-900 dark:text-zinc-100">
                      {(ud.domainInfo?.aRecords?.length ?? 0) > 0
                        ? ud.domainInfo.aRecords.join(', ')
                        : 'None / Unavailable'}
                    </span>
                  </div>
                  <div>
                    <span className="text-zinc-500">Nameservers: </span>
                    <span className="text-zinc-900 dark:text-zinc-100">
                      {(ud.domainInfo?.nameservers?.length ?? 0) > 0
                        ? ud.domainInfo.nameservers.join(', ')
                        : 'Unavailable'}
                    </span>
                  </div>
                  {(ud.domainInfo?.cnameRecords?.length ?? 0) > 0 && (
                    <div>
                      <span className="text-zinc-500">CNAME: </span>
                      <span className="text-zinc-900 dark:text-zinc-100">
                        {ud.domainInfo.cnameRecords!.join(', ')}
                      </span>
                    </div>
                  )}
                  {(ud.domainInfo?.mxRecords?.length ?? 0) > 0 && (
                    <div>
                      <span className="text-zinc-500">MX: </span>
                      <span>{ud.domainInfo.mxRecords.join(', ')}</span>
                    </div>
                  )}
                  {ud.domainInfo?.note && (
                    <p className="text-zinc-500 font-sans pt-1">{ud.domainInfo.note}</p>
                  )}
                </div>
              </div>
            </div>

            {/* 2. TLS Certificate Posture */}
            <div className="lg:col-span-6 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Lock className="w-3.5 h-3.5 text-amber-500" />
                  <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                    HTTPS &amp; TLS Certificate Posture
                  </h3>
                </div>
                <span className="font-mono text-[11px] text-zinc-500 uppercase">
                  {ud.tlsInfo?.tlsStatus
                    ? ud.tlsInfo.tlsStatus.replace(/_/g, ' ')
                    : ud.tlsInfo?.httpsUsed
                      ? ud.tlsInfo.valid
                        ? 'TRUSTED TLS'
                        : 'WARNING'
                      : 'NO TLS'}
                </span>
              </div>
              <div className="p-5 space-y-4 text-xs">
                <dl className="grid grid-cols-2 gap-3">
                  <div>
                    <dt className="text-zinc-500">TLS Inspection Status</dt>
                    <dd className="mt-0.5 font-medium text-zinc-900 dark:text-zinc-100">
                      {formatTlsStatus(ud.tlsInfo?.tlsStatus)}
                      {typeof ud.tlsInfo?.durationMs === 'number'
                        ? ` (${ud.tlsInfo.durationMs} ms)`
                        : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Certificate Valid</dt>
                    <dd className="mt-0.5 font-medium text-zinc-900 dark:text-zinc-100">
                      {ud.tlsInfo?.valid === null || ud.tlsInfo?.valid === undefined
                        ? 'N/A'
                        : ud.tlsInfo.valid
                          ? 'Yes (Chain & Hostname Verified)'
                          : 'No (Validation Failed)'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Certificate Issuer</dt>
                    <dd className="mt-0.5 text-zinc-900 dark:text-zinc-100">
                      {ud.tlsInfo?.issuer || 'Unavailable'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Subject CN</dt>
                    <dd className="mt-0.5 font-mono text-zinc-900 dark:text-zinc-100">
                      {ud.tlsInfo?.subject || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-zinc-500">Certificate Validity Window</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {ud.tlsInfo?.validFrom && ud.tlsInfo?.validTo
                        ? `${ud.tlsInfo.validFrom.slice(0, 10)} → ${ud.tlsInfo.validTo.slice(0, 10)} (${ud.tlsInfo.daysRemaining}d remaining)`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  {(ud.tlsInfo?.subjectAltNames?.length ?? 0) > 0 && (
                    <div className="col-span-2">
                      <dt className="text-zinc-500">Subject Alternative Names (SAN)</dt>
                      <dd className="mt-0.5 font-mono text-[11px] text-zinc-900 dark:text-zinc-100 break-all">
                        {ud.tlsInfo.subjectAltNames!.join(', ')}
                      </dd>
                    </div>
                  )}
                </dl>

                {(ud.tlsInfo?.warnings?.length ?? 0) > 0 && (
                  <div className="p-3 rounded-[2px] border border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300 space-y-1">
                    {ud.tlsInfo.warnings.map((w) => (
                      <div key={w}>{w}</div>
                    ))}
                  </div>
                )}

                <p className="text-[11px] text-zinc-500 leading-relaxed pt-1 border-t border-zinc-200 dark:border-[#242429]">
                  {ud.tlsInfo?.note || 'TLS metadata unavailable.'}
                </p>
              </div>
            </div>
          </div>

          {/* 3. EMBEDDED REDIRECT QUERY PARAMETERS */}
          {(ud.embeddedRedirects?.length ?? 0) > 0 && (
            <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between">
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Embedded Redirect Query Targets ({ud.embeddedRedirects.length})
                </h3>
                <span className="text-[11px] font-mono text-zinc-500">
                  Query-level forwarding destinations
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-[#242429] bg-zinc-50/50 dark:bg-[#0D0D0F] text-zinc-500">
                      <th className="py-2.5 px-4 font-medium">Parameter</th>
                      <th className="py-2.5 px-4 font-medium">Classification</th>
                      <th className="py-2.5 px-4 font-medium">Decoded Destination</th>
                      <th className="py-2.5 px-4 font-medium">Target Host</th>
                      <th className="py-2.5 px-4 font-medium">Observations</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                    {ud.embeddedRedirects.map((er, i) => {
                      const cls = formatRedirectClassification(er.classification);
                      return (
                        <tr key={`${er.paramName}_${i}`}>
                          <td className="py-2.5 px-4 font-mono text-zinc-700 dark:text-zinc-300">
                            {er.paramName}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <span
                              className={`px-1.5 py-0.5 rounded-[2px] border font-mono text-[10px] uppercase ${cls.colorClass}`}
                            >
                              {cls.label}
                            </span>
                          </td>
                          <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-md break-all">
                            <div>{er.decodedUrl}</div>
                            {er.encodingDepth && er.encodingDepth > 1 && (
                              <div className="text-[10px] text-amber-600 dark:text-amber-400 mt-0.5">
                                Encoded {er.encodingDepth} layer(s)
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-zinc-600 dark:text-zinc-300">
                            {er.host || 'N/A'}
                            {er.isReservedDestination && (
                              <div className="text-[10px] text-sky-600 dark:text-sky-400">
                                Reserved target
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4 text-amber-700 dark:text-amber-400">
                            {er.suspiciousReasons?.join(', ') || 'Recorded'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 4. REDIRECT CHAIN INVESTIGATION TIMELINE */}
          <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
                  Redirect Chain Investigation Timeline
                </h3>
                <p className="text-[11px] text-zinc-500">
                  Every hop is resolved and checked against private and restricted network policies prior to connection
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs font-mono">
                {ud.redirectChain?.redirectStatus &&
                ud.redirectChain.redirectStatus !== 'no_redirect_observed' &&
                ud.redirectChain.redirectStatus !== 'redirects_observed' ? (
                  <span className="px-2 py-0.5 rounded-[2px] border border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-[11px]">
                    {formatRedirectStatus(ud.redirectChain.redirectStatus)}
                  </span>
                ) : (
                  <span>
                    {ud.redirectChain?.totalRedirects ?? 0} redirect
                    {(ud.redirectChain?.totalRedirects ?? 0) === 1 ? '' : 's'} observed
                  </span>
                )}
                {ud.redirectChain?.loopDetected && (
                  <span className="px-2 py-0.5 rounded-[2px] border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-[11px]">
                    LOOP DETECTED
                  </span>
                )}
                {ud.redirectChain?.blocked && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[2px] border border-red-500/40 bg-red-500/10 text-red-500 text-[11px]">
                    <ShieldOff className="w-3 h-3" />
                    BLOCKED BY POLICY
                  </span>
                )}
              </div>
            </div>

            <div className="p-5">
              {(ud.redirectChain?.hops?.length ?? 0) === 0 ? (
                <div className="p-4 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-xs text-zinc-600 dark:text-zinc-400">
                  {ud.redirectChain?.note ||
                    'No redirect hops observed or redirect tracing disabled.'}
                </div>
              ) : (
                <div className="space-y-0">
                  {ud.redirectChain.hops.map((hop, idx) => {
                    const isLast = idx === ud.redirectChain.hops.length - 1;
                    return (
                      <div key={hop.step} className="relative flex gap-4">
                        <div className="flex flex-col items-center">
                          <div
                            className={`w-7 h-7 rounded-[2px] border flex items-center justify-center font-mono text-[11px] font-semibold shrink-0 ${
                              hop.isCrossDomain
                                ? 'border-amber-500/50 bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                : isLast && !ud.redirectChain.blocked
                                  ? 'border-lime-500/50 bg-lime-500/15 text-lime-700 dark:text-lime-400'
                                  : 'border-zinc-300 dark:border-[#2C2C33] bg-zinc-100 dark:bg-[#17171A] text-zinc-700 dark:text-zinc-300'
                            }`}
                          >
                            0{hop.step}
                          </div>
                          {(!isLast || ud.redirectChain.blocked) && (
                            <div className="w-px flex-1 bg-zinc-300 dark:bg-[#2C2C33] my-1 flex items-center justify-center">
                              <ArrowDown className="w-3 h-3 text-zinc-400 bg-white dark:bg-[#111113]" />
                            </div>
                          )}
                        </div>

                        <div className="flex-1 pb-4 min-w-0">
                          <div className="p-3 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] space-y-1">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <div className="flex items-center gap-2 font-mono">
                                <span className="px-1.5 py-0.5 rounded-[2px] bg-zinc-200 dark:bg-[#1C1C21] text-zinc-800 dark:text-zinc-200 text-[11px]">
                                  HTTP {hop.statusCode}
                                </span>
                                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                                  {hop.host}
                                </span>
                              </div>
                              {hop.isCrossDomain && (
                                <span className="font-mono text-[11px] text-amber-600 dark:text-amber-400">
                                  Cross-domain transition
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400 break-all">
                              {hop.url}
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}

                  {ud.redirectChain.blocked && (
                    <div className="relative flex gap-4">
                      <div className="flex flex-col items-center">
                        <div className="w-7 h-7 rounded-[2px] border border-red-500/50 bg-red-500/15 text-red-500 flex items-center justify-center shrink-0">
                          <ShieldOff className="w-3.5 h-3.5" />
                        </div>
                      </div>
                      <div className="flex-1 p-3 rounded-[2px] border border-red-500/35 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
                        <div className="font-semibold">Destination Blocked by Security Policy</div>
                        <div className="mt-0.5 font-mono text-[11px]">
                          {ud.redirectChain.blockedReason}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* External Threat Intelligence */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F]">
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
            External Threat Intelligence References
          </h3>
        </div>
        {threatIntel.length === 0 ? (
          <div className="p-5 text-xs text-zinc-500">
            No external threat intelligence checks were executed for this scan.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-zinc-200 dark:divide-[#242429]">
            {threatIntel.map((ti) => {
              const tiStatus = formatThreatIntelStatus(ti.status);
              return (
                <div key={ti.provider} className="p-5 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                      {ti.provider}
                    </span>
                    <span className={`font-mono uppercase text-[11px] ${tiStatus.colorClass}`}>
                      {tiStatus.label}
                      {ti.httpStatus ? ` · HTTP ${ti.httpStatus}` : ''}
                      {typeof ti.latencyMs === 'number' ? ` · ${ti.latencyMs} ms` : ''}
                    </span>
                  </div>
                  <p className="text-zinc-600 dark:text-zinc-300">{ti.summary}</p>
                  {ti.note && <p className="text-[11px] text-zinc-500">{ti.note}</p>}
                  {ti.referenceUrl && (
                    <a
                      href={ti.referenceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-lime-700 dark:text-lime-400 hover:underline pt-1"
                    >
                      <span>Open Provider Reference</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
          </div>
        )}
      </section>

      {/* Collapsible Raw Technical Details for Advanced Analysts */}
      <section className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <button
          type="button"
          onClick={() => setShowRaw((v) => !v)}
          className="w-full px-5 py-3 flex items-center justify-between text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-[#17171A] cursor-pointer"
        >
          <span className="inline-flex items-center gap-2 font-mono">
            <Code2 className="w-4 h-4 text-zinc-500" />
            <span>Raw Forensic Telemetry Payload (JSON)</span>
          </span>
          <span className="font-mono text-zinc-500">{showRaw ? 'Collapse' : 'Expand'}</span>
        </button>
        {showRaw && (
          <div className="border-t border-zinc-200 dark:border-[#242429] p-4 bg-[#070708]">
            <pre className="text-[11px] font-mono text-zinc-200 overflow-x-auto max-h-96">
              {JSON.stringify(scan, null, 2)}
            </pre>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={confirmDelete}
        title="Delete Investigation Record"
        description={`Permanently delete investigation ${scan.id} for "${scan.target}" from your CyberVault workspace? This cannot be undone.`}
        confirmLabel="Delete Record"
        onConfirm={handleDelete}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  );
}
