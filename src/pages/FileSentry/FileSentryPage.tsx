import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileSearch,
  FileUp,
  Fingerprint,
  FolderArchive,
  Play,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../../services/api';
import type { AppSettings, FileSentryCapabilities, ScanRecord } from '../../types/security';
import { ScanStageTracker } from '../../components/ScanStageTracker';
import { RiskIndicator } from '../../components/RiskIndicator';
import { formatBytes, formatDateTime, getAssessmentStyle } from '../../utils/format';
import { useNotifications } from '../../context/NotificationContext';

const FILESENTRY_STAGES = [
  '01 Receiving File',
  '02 Validating File',
  '03 Identifying File Format',
  '04 Calculating Cryptographic Fingerprints',
  '05 Inspecting Metadata',
  '06 Extracting File Contents',
  '07 Analysing Text and Embedded URLs',
  '08 Inspecting File Structure',
  '09 Running Antivirus Scan',
  '10 Running Pattern-Based Malware Analysis',
  '11 Checking Threat Intelligence',
  '12 Calculating Risk Assessment',
  '13 Preparing Final Report',
];

const SUPPORTED_EXTENSIONS = [
  'PDF', 'DOCX', 'XLSX', 'PPTX', 'ZIP', 'RAR', '7Z', 'EXE', 'DLL', 'MSI',
  'APK', 'ISO', 'PY', 'JS', 'TS', 'JSON', 'XML', 'HTML', 'CSS', 'TXT',
  'CSV', 'JPG', 'PNG', 'WEBP', 'MP4', 'MP3', 'Custom Binaries',
];

export function FileSentryPage() {
  const [queuedFiles, setQueuedFiles] = useState<File[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [capabilities, setCapabilities] = useState<FileSentryCapabilities | null>(null);
  const [enableIntel, setEnableIntel] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [recentFiles, setRecentFiles] = useState<ScanRecord[]>([]);
  const [completedScans, setCompletedScans] = useState<ScanRecord[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const navigate = useNavigate();
  const { refreshNotifications } = useNotifications();

  const loadContext = async () => {
    try {
      const [s, history, caps] = await Promise.all([
        api.getSettings(),
        api.listScans({ module: 'file', pageSize: 8 }),
        api.getFileSentryCapabilities().catch(() => null),
      ]);
      setSettings(s);
      setEnableIntel(s.enableExternalIntel);
      setRecentFiles(history.items);
      if (caps) setCapabilities(caps);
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
        prev < FILESENTRY_STAGES.length - 1 ? prev + 1 : prev
      );
    }, 350);
    return () => clearInterval(timer);
  }, [scanning]);

  const addFiles = (incoming: FileList | null) => {
    if (!incoming || incoming.length === 0) return;
    setError(null);
    const maxBytes = (settings?.maxUploadMb || 25) * 1024 * 1024;
    const next: File[] = [...queuedFiles];
    const warnings: string[] = [];

    for (const file of Array.from(incoming)) {
      if (file.size > maxBytes) {
        warnings.push(
          `"${file.name}" (${formatBytes(file.size)}) exceeds the configured ${settings?.maxUploadMb || 25} MB ceiling.`
        );
        continue;
      }
      const dup = next.some(
        (existing) => existing.name === file.name && existing.size === file.size
      );
      if (!dup && next.length < 10) {
        next.push(file);
      }
    }

    if (warnings.length > 0) {
      setError(warnings.join(' '));
    }
    setQueuedFiles(next);
  };

  const removeQueuedFile = (index: number) => {
    setQueuedFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const runScan = async (filesToScan: File[]) => {
    if (filesToScan.length === 0) return;
    setScanning(true);
    setError(null);
    setCompletedScans([]);

    try {
      const res = await api.scanFiles(filesToScan, enableIntel);
      setQueuedFiles((prev) => prev.filter((f) => !filesToScan.includes(f)));
      setCompletedScans(res.scans);
      void refreshNotifications(true);
      await loadContext();
      if (res.scans.length === 1) {
        navigate(`/scans/${res.scans[0].id}`);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Workstation Header */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-lime-700 dark:text-lime-400">
            <FileSearch className="w-4 h-4" />
            <span>FILESENTRY WORKSTATION</span>
          </div>
          <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
            Static File &amp; Artifact Forensics
          </h2>
          <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400 max-w-2xl leading-relaxed">
            Any file type is accepted up to {settings?.maxUploadMb || 25} MB per artifact. Uploaded payloads are inspected statically in isolation and never executed.
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs font-mono text-zinc-500 dark:text-zinc-400 shrink-0">
          <span>Max Size: {settings?.maxUploadMb || 25} MB</span>
          <span aria-hidden="true">·</span>
          <span>Batch Limit: 10 files</span>
        </div>
      </div>

      {/* Split Digital Forensics Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* LEFT / PRIMARY INTAKE WORKSPACE */}
        <div className="lg:col-span-7 space-y-5">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              addFiles(e.dataTransfer.files);
            }}
            className={`relative rounded-[3px] border p-8 sm:p-11 text-center forensic-grid transition-colors ${
              dragOver
                ? 'border-lime-500 bg-lime-500/10'
                : 'border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] hover:border-zinc-400 dark:hover:border-zinc-600'
            }`}
          >
            <span className="absolute top-2.5 left-2.5 w-3 h-3 border-t border-l border-zinc-400/50 dark:border-zinc-600" aria-hidden="true" />
            <span className="absolute top-2.5 right-2.5 w-3 h-3 border-t border-r border-zinc-400/50 dark:border-zinc-600" aria-hidden="true" />
            <span className="absolute bottom-2.5 left-2.5 w-3 h-3 border-b border-l border-zinc-400/50 dark:border-zinc-600" aria-hidden="true" />
            <span className="absolute bottom-2.5 right-2.5 w-3 h-3 border-b border-r border-zinc-400/50 dark:border-zinc-600" aria-hidden="true" />

            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                addFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <div className="w-12 h-12 mx-auto rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#17171A] flex items-center justify-center">
              <FileUp className="w-5 h-5 text-lime-600 dark:text-lime-400" />
            </div>
            <h3 className="mt-4 text-base font-display font-semibold text-zinc-950 dark:text-white">
              Drop artifacts here for forensic intake
            </h3>
            <p className="mt-1.5 text-xs text-zinc-600 dark:text-zinc-400 max-w-md mx-auto leading-relaxed">
              Accepts executables, documents, archives, scripts, images, media, and unrecognized binaries without MIME restrictions.
            </p>
            <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="px-4 py-2.5 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 hover:bg-zinc-800 dark:hover:bg-lime-300 text-xs font-semibold transition-colors cursor-pointer"
              >
                Browse Files
              </button>
              {queuedFiles.length > 0 && (
                <button
                  type="button"
                  onClick={() => runScan(queuedFiles)}
                  disabled={scanning}
                  className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-[2px] border border-lime-600/40 dark:border-lime-400/40 bg-lime-500/10 text-lime-800 dark:text-lime-300 hover:bg-lime-500/20 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Start Inspection ({queuedFiles.length})</span>
                </button>
              )}
            </div>

            <div className="mt-7 pt-4 border-t border-zinc-200 dark:border-[#222227] text-[11px] font-mono text-zinc-500 leading-relaxed">
              {SUPPORTED_EXTENSIONS.join(' · ')}
            </div>
          </div>

          {/* External Hash Lookup Control */}
          <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs">
            <label className="flex items-center gap-2.5 text-zinc-700 dark:text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={enableIntel}
                onChange={(e) => setEnableIntel(e.target.checked)}
                className="rounded-[2px] border-zinc-400 accent-lime-500"
              />
              <span>
                Include external SHA-256 hash reputation check (file bytes remain local)
              </span>
            </label>
            <span className="font-mono text-[11px] text-zinc-500">
              Hash-only lookup
            </span>
          </div>

          {error && (
            <div className="rounded-[3px] border border-red-500/35 bg-red-500/10 p-3.5 flex items-start gap-2.5 text-xs text-red-600 dark:text-red-400">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {scanning && (
            <ScanStageTracker
              title="Executing FileSentry Inspection Pipeline"
              stages={FILESENTRY_STAGES}
              activeStageIndex={activeStage}
              accent="lime"
            />
          )}

          {/* Selected File Queue */}
          {queuedFiles.length > 0 && !scanning && (
            <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-4 py-3 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between text-xs">
                <span className="font-display font-semibold text-zinc-900 dark:text-white">
                  Intake Queue ({queuedFiles.length})
                </span>
                <button
                  type="button"
                  onClick={() => setQueuedFiles([])}
                  className="font-mono text-[11px] text-zinc-500 hover:text-red-500 cursor-pointer"
                >
                  Clear queue
                </button>
              </div>
              <div className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {queuedFiles.map((file, idx) => (
                  <div
                    key={`${file.name}_${file.size}_${idx}`}
                    className="flex items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                        {file.name}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                        {formatBytes(file.size)} · {file.type || 'application/octet-stream'}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => runScan([file])}
                        className="px-2.5 py-1 rounded-[2px] border border-lime-600/35 dark:border-lime-400/35 text-lime-700 dark:text-lime-400 hover:bg-lime-500/10 font-medium cursor-pointer"
                      >
                        Inspect
                      </button>
                      <button
                        type="button"
                        onClick={() => removeQueuedFile(idx)}
                        className="p-1 text-zinc-400 hover:text-red-500 rounded-[2px] cursor-pointer"
                        aria-label={`Remove ${file.name}`}
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {completedScans.length > 1 && (
            <div className="rounded-[3px] border border-lime-600/35 dark:border-lime-400/35 bg-lime-500/8 p-4 space-y-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-lime-700 dark:text-lime-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>Batch Inspection Complete ({completedScans.length} artifacts)</span>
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
        </div>

        {/* RIGHT / OPEN METHODOLOGY SPECIFICATION */}
        <aside className="lg:col-span-5 border-t lg:border-t-0 lg:border-l border-zinc-200 dark:border-[#242429] pt-6 lg:pt-0 lg:pl-7 space-y-6 text-xs">
          <div>
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
              Inspection Methodology
            </h3>
            <p className="mt-1 text-zinc-500">
              Non-executing static inspection pipeline
            </p>
          </div>

          <div className="space-y-5">
            <div className="flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-lime-600 dark:text-lime-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  File Signature &amp; Spoofing Verification
                </div>
                <p className="mt-1 text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Inspects raw magic-byte headers (executables, PDF, Office containers, archives, media) to catch files disguised under misleading extensions.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <Fingerprint className="w-4 h-4 text-lime-600 dark:text-lime-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Cryptographic Fingerprinting &amp; Entropy
                </div>
                <p className="mt-1 text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Generates authoritative SHA-256 hashes alongside legacy SHA-1 and MD5 identifiers, plus Shannon byte entropy (0–8.0) to highlight packed or encrypted payloads.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <FolderArchive className="w-4 h-4 text-lime-600 dark:text-lime-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Metadata &amp; Safe Archive Inspection
                </div>
                <p className="mt-1 text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Extracts PDF actions, Office macro markers, EXIF tags, executable section headers, and archive entries with path-traversal and password-protection checks without disk extraction.
                </p>
              </div>
            </div>

            {capabilities && (
              <div className="pt-4 border-t border-zinc-200 dark:border-[#242429] space-y-2.5">
                <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Engine Coverage on This Host
                </div>
                <dl className="space-y-2 text-[11px]">
                  <div className="flex items-start justify-between gap-3">
                    <dt className="text-zinc-500">ClamAV Antivirus</dt>
                    <dd
                      className={`font-mono text-right ${
                        capabilities.clamav.available
                          ? 'text-lime-700 dark:text-lime-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {capabilities.clamav.available
                        ? `Available (${capabilities.clamav.signatureVersion || capabilities.clamav.mode})`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex items-start justify-between gap-3">
                    <dt className="text-zinc-500">
                      {capabilities.yara.nativeBinaryAvailable
                        ? 'Native YARA & Pattern Rules'
                        : 'Pattern-Based Analysis'}
                    </dt>
                    <dd className="font-mono text-right text-zinc-800 dark:text-zinc-200">
                      {capabilities.yara.rulesCount} rules (
                      {capabilities.yara.nativeBinaryAvailable
                        ? 'native YARA + JS'
                        : 'built-in JS; native YARA unavailable'})
                    </dd>
                  </div>
                  <div className="flex items-start justify-between gap-3">
                    <dt className="text-zinc-500">Image / PDF OCR</dt>
                    <dd className="font-mono text-right text-amber-700 dark:text-amber-400">
                      {capabilities.ocr.available ? 'Available' : 'Unavailable'}
                    </dd>
                  </div>
                </dl>
                {!capabilities.clamav.available && (
                  <p className="text-[11px] text-zinc-500 leading-relaxed">
                    {capabilities.clamav.note}
                  </p>
                )}
              </div>
            )}

            <div className="pt-4 border-t border-zinc-200 dark:border-[#242429] space-y-1.5">
              <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                Privacy &amp; Temporary File Handling
              </div>
              <p className="text-zinc-600 dark:text-zinc-400 leading-relaxed">
                Uploaded artifacts are isolated under temporary identifiers during analysis and deleted immediately once the report is saved. Extracted URLs are inspected passively through LinkShield without visiting external pages automatically.
              </p>
            </div>
          </div>
        </aside>
      </div>

      {/* Recent File Investigations */}
      <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] flex items-center justify-between">
          <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
            Recent File Investigations
          </h3>
          <span className="text-xs font-mono text-zinc-500">
            {recentFiles.length} shown
          </span>
        </div>
        {recentFiles.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-500">
            No file inspections recorded yet. Drop or browse an artifact above to run your first forensic check.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                  <th className="py-2.5 px-4 font-medium">Scan ID</th>
                  <th className="py-2.5 px-4 font-medium">Filename</th>
                  <th className="py-2.5 px-4 font-medium">Detected Format</th>
                  <th className="py-2.5 px-4 font-medium">SHA-256</th>
                  <th className="py-2.5 px-4 font-medium">Assessment</th>
                  <th className="py-2.5 px-4 font-medium">Risk Tier</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {recentFiles.map((s) => {
                  const ast = getAssessmentStyle(s.finalAssessment);
                  return (
                    <tr
                      key={s.id}
                      onClick={() => navigate(`/scans/${s.id}`)}
                      className="hover:bg-zinc-50 dark:hover:bg-[#17171A] cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-zinc-500 whitespace-nowrap">
                        {s.id}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[200px] truncate">
                        {s.target}
                      </td>
                      <td className="py-2.5 px-4 text-zinc-600 dark:text-zinc-300">
                        {s.fileDetails?.detectedType || 'Unknown'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-500">
                        {s.targetSecondary ? `${s.targetSecondary.slice(0, 16)}...` : '—'}
                      </td>
                      <td className="py-2.5 px-4">
                        <span
                          className={`inline-block px-2 py-0.5 rounded-[2px] border font-mono text-[10px] uppercase ${ast.bg} ${ast.border} ${ast.text}`}
                        >
                          {ast.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-4">
                        <RiskIndicator level={s.riskLevel} compact />
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-zinc-500 whitespace-nowrap">
                        {s.scanStatus === 'completed_with_limitations'
                          ? 'Limited'
                          : s.scanStatus === 'failed'
                            ? 'Failed'
                            : 'Completed'}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                        {formatDateTime(s.createdAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
