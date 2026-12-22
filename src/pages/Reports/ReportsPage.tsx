import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, ExternalLink, FileText } from 'lucide-react';
import { api } from '../../services/api';
import type { ScanRecord } from '../../types/security';
import { RiskIndicator } from '../../components/RiskIndicator';
import { formatDateTime } from '../../utils/format';

export function ReportsPage() {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [moduleFilter, setModuleFilter] = useState<'all' | 'file' | 'url'>('all');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      try {
        const res = await api.listScans({ module: moduleFilter, pageSize: 50 });
        setScans(res.items);
      } catch {
        // ignore
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [moduleFilter]);

  const fileReports = scans.filter((s) => s.module === 'file').length;
  const urlReports = scans.filter((s) => s.module === 'url').length;

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-zinc-500 dark:text-zinc-400">
            <FileText className="w-4 h-4" />
            <span>REPORT MANAGEMENT</span>
          </div>
          <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
            Forensic PDF Security Reports
          </h2>
          <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400">
            Download structured PDF reports containing verified cryptographic hashes, network telemetry, findings, and coverage limitations.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 rounded-[2px] border border-zinc-300 dark:border-[#242429] bg-zinc-100 dark:bg-[#0D0D0F] text-xs self-start sm:self-auto">
          {(['all', 'file', 'url'] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setModuleFilter(m)}
              className={`px-3 py-1.5 rounded-[2px] font-medium transition-colors cursor-pointer ${
                moduleFilter === m
                  ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                  : 'text-zinc-600 dark:text-zinc-400'
              }`}
            >
              {m === 'all' ? 'All Reports' : m === 'file' ? 'FileSentry' : 'LinkShield'}
            </button>
          ))}
        </div>
      </div>

      {/* Open Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 py-4 border-y border-zinc-200 dark:border-[#242429] text-xs">
        <div className="flex items-center justify-between">
          <span className="text-zinc-500">Available Reports</span>
          <span className="font-mono font-semibold tabular-nums text-lg">{scans.length}</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-zinc-500">File Inspection Reports</span>
          <span className="font-mono font-semibold tabular-nums text-lg text-lime-700 dark:text-lime-400">
            {fileReports}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-zinc-500">URL Investigation Reports</span>
          <span className="font-mono font-semibold tabular-nums text-lg text-amber-700 dark:text-amber-400">
            {urlReports}
          </span>
        </div>
      </div>

      <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-2.5">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-9 rounded-[2px] bg-zinc-100 dark:bg-[#17171A] animate-pulse" />
            ))}
          </div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center forensic-grid">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
              No downloadable reports generated yet
            </h3>
            <p className="mt-1.5 text-xs text-zinc-500 max-w-md mx-auto">
              Every completed FileSentry or LinkShield investigation automatically produces an exportable PDF report.
            </p>
            <div className="mt-5 flex justify-center gap-3">
              <Link
                to="/filesentry"
                className="px-4 py-2 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold"
              >
                Inspect a File
              </Link>
              <Link
                to="/linkshield"
                className="px-4 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium"
              >
                Analyse a URL
              </Link>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                  <th className="py-2.5 px-4 font-medium">Report ID</th>
                  <th className="py-2.5 px-4 font-medium">Module</th>
                  <th className="py-2.5 px-4 font-medium">Asset Name</th>
                  <th className="py-2.5 px-4 font-medium">Risk Classification</th>
                  <th className="py-2.5 px-4 font-medium">Generated</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-zinc-50 dark:hover:bg-[#17171A] transition-colors">
                    <td className="py-2.5 px-4 font-mono text-zinc-500 whitespace-nowrap">{s.id}</td>
                    <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                      <span
                        className={
                          s.module === 'file'
                            ? 'text-lime-700 dark:text-lime-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }
                      >
                        {s.module === 'file' ? 'FileSentry' : 'LinkShield'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-900 dark:text-zinc-100 max-w-[260px] truncate">
                      {s.target}
                    </td>
                    <td className="py-2.5 px-4">
                      <RiskIndicator level={s.riskLevel} compact />
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                      {formatDateTime(s.createdAt)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          to={`/scans/${s.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F]"
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>View</span>
                        </Link>
                        <a
                          href={api.getReportPdfUrl(s.id)}
                          download
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold"
                        >
                          <Download className="w-3 h-3" />
                          <span>PDF</span>
                        </a>
                      </div>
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
