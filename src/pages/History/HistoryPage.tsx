import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  ChevronLeft,
  ChevronRight,
  Download,
  History,
  Search,
  Trash2,
} from 'lucide-react';
import { api } from '../../services/api';
import type { ScanRecord } from '../../types/security';
import { RiskIndicator } from '../../components/RiskIndicator';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { formatDateTime } from '../../utils/format';
import { useNotifications } from '../../context/NotificationContext';

type HistoryTab = 'all' | 'file' | 'url' | 'high_risk' | 'inconclusive';

export function HistoryPage() {
  const [searchParams] = useSearchParams();
  const [tab, setTab] = useState<HistoryTab>('all');
  const [search, setSearch] = useState(searchParams.get('search') || '');
  const [riskFilter, setRiskFilter] = useState('all');
  const [fileTypeFilter, setFileTypeFilter] = useState('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [sortBy, setSortBy] = useState<'created_at' | 'risk_score' | 'target'>('created_at');
  const [sortDir, setSortDir] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [items, setItems] = useState<ScanRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [deleteTarget, setDeleteTarget] = useState<ScanRecord | null>(null);
  const navigate = useNavigate();
  const { refreshNotifications, pushToast } = useNotifications();

  useEffect(() => {
    const q = searchParams.get('search');
    if (q !== null) {
      setSearch(q);
      setPage(1);
    }
  }, [searchParams]);

  const fetchHistory = async () => {
    setLoading(true);
    try {
      const res = await api.listScans({
        module: tab === 'file' ? 'file' : tab === 'url' ? 'url' : 'all',
        highRiskOnly: tab === 'high_risk' ? 'true' : undefined,
        inconclusiveOnly: tab === 'inconclusive' ? 'true' : undefined,
        riskLevel: riskFilter,
        fileType: fileTypeFilter,
        search,
        dateFrom: dateFrom || undefined,
        dateTo: dateTo || undefined,
        sortBy,
        sortDir,
        page,
        pageSize,
      });
      setItems(res.items);
      setTotal(res.total);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchHistory();
  }, [tab, riskFilter, fileTypeFilter, dateFrom, dateTo, sortBy, sortDir, page, search]);

  const handleDelete = async () => {
    if (!deleteTarget) return;
    const deletedName = deleteTarget.target;
    await api.deleteScan(deleteTarget.id);
    setDeleteTarget(null);
    void refreshNotifications(false);
    pushToast({
      title: 'Investigation record deleted',
      message: `Removed ${deletedName} from archive.`,
      severity: 'info',
    });
    void fetchHistory();
  };

  const resetFilters = () => {
    setTab('all');
    setSearch('');
    setRiskFilter('all');
    setFileTypeFilter('all');
    setDateFrom('');
    setDateTo('');
    setPage(1);
  };

  const hasActiveFilters =
    tab !== 'all' ||
    search.trim() !== '' ||
    riskFilter !== 'all' ||
    fileTypeFilter !== 'all' ||
    dateFrom !== '' ||
    dateTo !== '';

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-7">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-zinc-500 dark:text-zinc-400">
            <History className="w-4 h-4" />
            <span>INVESTIGATION ARCHIVE</span>
          </div>
          <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
            Scan History &amp; Case Ledger
          </h2>
          <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400">
            Query, filter, and export your FileSentry and LinkShield inspection records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-[2px] border border-zinc-300 dark:border-[#242429] bg-zinc-100 dark:bg-[#0D0D0F] self-start md:self-auto">
          {(
            [
              ['all', 'All'],
              ['file', 'FileSentry'],
              ['url', 'LinkShield'],
              ['high_risk', 'High-Risk'],
              ['inconclusive', 'Inconclusive'],
            ] as Array<[HistoryTab, string]>
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => {
                setTab(key);
                setPage(1);
              }}
              className={`px-3 py-1.5 rounded-[2px] text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                tab === key
                  ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-3 text-xs">
        <div className="lg:col-span-2 relative">
          <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Filter by ID, filename, URL, SHA-256, domain..."
            className="w-full h-9 pl-8 pr-3 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] font-mono text-zinc-900 dark:text-zinc-100"
          />
        </div>

        <select
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
            setPage(1);
          }}
          className="h-9 px-2.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-zinc-900 dark:text-zinc-100"
        >
          <option value="all">All Risk Levels</option>
          <option value="Critical Risk">Critical Risk</option>
          <option value="High Risk">High Risk</option>
          <option value="Medium Risk">Medium Risk</option>
          <option value="Low Risk">Low Risk</option>
          <option value="Minimal Risk">Minimal Risk</option>
          <option value="Inconclusive">Inconclusive</option>
        </select>

        <select
          value={fileTypeFilter}
          onChange={(e) => {
            setFileTypeFilter(e.target.value);
            setPage(1);
          }}
          className="h-9 px-2.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-zinc-900 dark:text-zinc-100"
        >
          <option value="all">All File Formats</option>
          <option value="Document">Document</option>
          <option value="Executable">Executable</option>
          <option value="Archive">Archive</option>
          <option value="Script / Code">Script / Code</option>
          <option value="Image">Image</option>
          <option value="Data">Data</option>
          <option value="Unknown">Unknown</option>
        </select>

        <input
          type="date"
          value={dateFrom}
          onChange={(e) => {
            setDateFrom(e.target.value);
            setPage(1);
          }}
          aria-label="Date from"
          className="h-9 px-2.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] font-mono text-zinc-900 dark:text-zinc-100"
        />

        <input
          type="date"
          value={dateTo}
          onChange={(e) => {
            setDateTo(e.target.value);
            setPage(1);
          }}
          aria-label="Date to"
          className="h-9 px-2.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] font-mono text-zinc-900 dark:text-zinc-100"
        />

        <select
          value={`${sortBy}:${sortDir}`}
          onChange={(e) => {
            const [col, dir] = e.target.value.split(':');
            setSortBy(col as 'created_at' | 'risk_score' | 'target');
            setSortDir(dir as 'asc' | 'desc');
          }}
          className="h-9 px-2.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-zinc-900 dark:text-zinc-100"
        >
          <option value="created_at:desc">Newest First</option>
          <option value="created_at:asc">Oldest First</option>
          <option value="risk_score:desc">Highest Risk</option>
          <option value="risk_score:asc">Lowest Risk</option>
          <option value="target:asc">Asset A–Z</option>
        </select>
      </div>

      {/* Investigation Archive Table */}
      <div className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-2.5">
            {[0, 1, 2, 3, 4].map((i) => (
              <div key={i} className="h-9 rounded-[2px] bg-zinc-100 dark:bg-[#17171A] animate-pulse" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="p-12 text-center forensic-grid">
            <h3 className="text-sm font-display font-semibold text-zinc-900 dark:text-white">
              {hasActiveFilters
                ? 'No matching investigations in archive'
                : 'Investigation archive is empty'}
            </h3>
            <p className="mt-1.5 text-xs text-zinc-500 max-w-md mx-auto">
              {hasActiveFilters
                ? 'Adjust your search query, date window, or risk filters to inspect other records.'
                : 'Start your first static file inspection in FileSentry or URL telemetry check in LinkShield.'}
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-3">
              {hasActiveFilters ? (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="px-3.5 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium cursor-pointer"
                >
                  Reset Filters
                </button>
              ) : (
                <>
                  <Link
                    to="/filesentry"
                    className="px-4 py-2 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold"
                  >
                    Open FileSentry
                  </Link>
                  <Link
                    to="/linkshield"
                    className="px-4 py-2 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium"
                  >
                    Open LinkShield
                  </Link>
                </>
              )}
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] text-zinc-500">
                  <th className="py-2.5 px-4 font-medium">Investigation ID</th>
                  <th className="py-2.5 px-4 font-medium">Asset</th>
                  <th className="py-2.5 px-4 font-medium">Type</th>
                  <th className="py-2.5 px-4 font-medium">Risk Level</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Date</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#222227]">
                {items.map((scan) => {
                  const statusLabel =
                    scan.urlDetails?.networkOutcome === 'ssrf_policy_blocked' ||
                    scan.urlDetails?.redirectChain?.blocked
                      ? 'Blocked'
                      : scan.scanStatus === 'completed_with_limitations'
                        ? 'Limited'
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
                      <td className="py-2.5 px-4 font-mono text-zinc-950 dark:text-zinc-100 max-w-[260px] truncate">
                        {scan.target}
                      </td>
                      <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                        <span
                          className={
                            scan.module === 'file'
                              ? 'text-lime-700 dark:text-lime-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }
                        >
                          {scan.module === 'file' ? 'FileSentry' : 'LinkShield'}
                        </span>
                      </td>
                      <td className="py-2.5 px-4">
                        <RiskIndicator level={scan.riskLevel} compact />
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-zinc-500 whitespace-nowrap">
                        {statusLabel}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                        {formatDateTime(scan.createdAt)}
                      </td>
                      <td
                        className="py-2.5 px-4 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          <a
                            href={api.getReportPdfUrl(scan.id)}
                            download
                            className="p-1.5 rounded-[2px] text-zinc-500 hover:text-lime-600 dark:hover:text-lime-400"
                            title="Download PDF Report"
                            aria-label={`Download PDF report for ${scan.target}`}
                          >
                            <Download className="w-3.5 h-3.5" />
                          </a>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(scan)}
                            className="p-1.5 rounded-[2px] text-zinc-500 hover:text-red-500 cursor-pointer"
                            title="Delete Record"
                            aria-label={`Delete ${scan.target}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div className="px-4 py-3 border-t border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between text-xs text-zinc-500">
          <span className="font-mono tabular-nums">
            Showing {items.length} of {total} record(s)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="p-1.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] disabled:opacity-40 cursor-pointer"
              aria-label="Previous page"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <span className="font-mono tabular-nums">
              {page} / {totalPages}
            </span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="p-1.5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] disabled:opacity-40 cursor-pointer"
              aria-label="Next page"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Investigation Record"
        description={`Delete investigation "${deleteTarget?.target}" (${deleteTarget?.id}) permanently?`}
        confirmLabel="Delete"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
