import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Eye,
  FileDown,
  FileText,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  Search,
  X,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { ReportPreviewModal } from '@/components/reports/ReportPreviewModal';
import { fetchInvestigations } from '@/services/investigationService';
import { downloadInvestigationPdf } from '@/utils/pdfReportGenerator';
import { getRiskMeta } from '@/utils/riskStyles';

const PAGE_LIMIT = 10;

const SEVERITY_OPTIONS = [
  { value: '', label: 'All Severities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
];

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function ReportsSkeleton() {
  return (
    <Card>
      <CardContent className="space-y-3" aria-label="Loading saved investigations">
        {[0, 1, 2, 3].map((idx) => (
          <div
            key={idx}
            className="animate-pulse rounded-xl border border-border-subtle bg-navy-950/60 p-4"
          >
            <div className="flex items-center justify-between gap-3">
              <div className="h-4 w-40 rounded bg-slate-700/70" />
              <div className="h-8 w-44 rounded bg-slate-700/60" />
            </div>
            <div className="mt-3 h-3.5 w-2/3 rounded bg-slate-800/80" />
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function ReportsPage() {
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [page, setPage] = useState(1);

  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: PAGE_LIMIT,
    total: 0,
    totalPages: 1,
  });
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  const [previewTarget, setPreviewTarget] = useState(null);
  const [exportMessage, setExportMessage] = useState('');
  const [exportError, setExportError] = useState('');

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadInvestigations = useCallback(async () => {
    setIsLoading(true);
    setError('');

    try {
      const response = await fetchInvestigations({
        page,
        limit: PAGE_LIMIT,
        severity: severity || undefined,
        search: debouncedSearch || undefined,
        sortBy: 'date',
        sortOrder: 'desc',
      });
      const payload = response?.data;
      setItems(Array.isArray(payload?.items) ? payload.items : []);
      setPagination(
        payload?.pagination || {
          page,
          limit: PAGE_LIMIT,
          total: 0,
          totalPages: 1,
        }
      );
    } catch (err) {
      setItems([]);
      setError(err?.message || 'Unable to load saved investigations for reporting.');
    } finally {
      setIsLoading(false);
    }
  }, [page, severity, debouncedSearch]);

  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  const handleDownloadPdf = (investigation) => {
    setExportError('');
    setExportMessage('');
    try {
      const filename = downloadInvestigationPdf(investigation);
      setExportMessage(`Exported ${filename}`);
    } catch (err) {
      setExportError(err?.message || 'Failed to generate PDF report.');
    }
  };

  const hasActiveFilters = Boolean(debouncedSearch || severity);

  const handleResetFilters = () => {
    setSearchInput('');
    setDebouncedSearch('');
    setSeverity('');
    setPage(1);
  };

  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Intel Reports"
        description="Preview forensic investigation summaries and export multi-page PDF reports."
        actions={
          <Link to="/analyze">
            <Button variant="primary" size="sm">
              <ScanSearch className="h-3.5 w-3.5" />
              <span>Start Investigation</span>
            </Button>
          </Link>
        }
      />

      {/* Search & Severity Filter */}
      <Card>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="relative md:col-span-8">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search saved investigations by ID or message text..."
                aria-label="Search reports by investigation ID or message"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 pl-9 pr-9 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              />
              {searchInput && (
                <button
                  type="button"
                  onClick={() => setSearchInput('')}
                  aria-label="Clear search"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="md:col-span-4">
              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter reports by severity"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              >
                {SEVERITY_OPTIONS.map((opt) => (
                  <option key={opt.value || 'all-sev'} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              {pagination.total} report-ready investigation{pagination.total === 1 ? '' : 's'}
            </span>
            {hasActiveFilters && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleResetFilters}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Clear Filters</span>
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {exportMessage && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-risk-low/35 bg-risk-low/10 px-4 py-2.5 text-xs text-risk-low-soft">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span className="font-mono">{exportMessage}</span>
          </div>
          <button
            type="button"
            onClick={() => setExportMessage('')}
            aria-label="Dismiss export notice"
            className="rounded p-1 hover:bg-navy-800 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {exportError && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-risk-high/40 bg-risk-high/10 px-4 py-2.5 text-xs text-risk-high-soft">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{exportError}</span>
          </div>
          <button
            type="button"
            onClick={() => setExportError('')}
            aria-label="Dismiss export error"
            className="rounded p-1 hover:bg-navy-800 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {isLoading && <ReportsSkeleton />}

      {!isLoading && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Unable to Load Saved Investigations
                </h2>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={loadInvestigations}
              className="self-start sm:self-auto"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && items.length === 0 && (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-accent-blue/25 bg-accent-blue/10 text-accent-blue-glow">
              <FileText className="h-6 w-6" />
            </div>
            <h2 className="text-base font-semibold text-white">
              {hasActiveFilters
                ? 'No Matching Investigations'
                : 'No Investigations Available for Export'}
            </h2>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              {hasActiveFilters
                ? 'No saved investigations match your current search or severity filter.'
                : 'Analyze a suspicious message first to generate forensic PDF reports.'}
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              {hasActiveFilters && (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={handleResetFilters}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Clear Filters</span>
                </Button>
              )}
              <Link to="/analyze">
                <Button variant="primary" size="sm">
                  <ScanSearch className="h-3.5 w-3.5" />
                  <span>Start Investigation</span>
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && items.length > 0 && (
        <>
          <div className="space-y-3">
            {items.map((item) => {
              const targetId = item.investigationId || item._id;
              const score = Math.max(0, Math.min(100, Number(item.threatScore) || 0));
              const severityLevel = String(item.threatSeverity || 'LOW').toUpperCase();
              const riskMeta = getRiskMeta(severityLevel);
              const entityCount = Array.isArray(item.extractedEntities)
                ? item.extractedEntities.length
                : 0;
              const matchCount = Array.isArray(item.historicalMatches)
                ? item.historicalMatches.length
                : 0;

              return (
                <Card key={item._id || targetId} className="hover:border-border-default">
                  <CardContent className="flex flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <Link
                          to={`/investigations/${encodeURIComponent(targetId)}`}
                          className="font-mono text-sm font-semibold text-accent-blue-glow hover:underline"
                        >
                          {targetId}
                        </Link>
                        <span className="rounded border border-border-subtle bg-navy-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                          {item.communicationSource || 'OTHER'}
                        </span>
                        <RiskBadge level={severityLevel} />
                        <span
                          className="font-mono text-xs font-bold tabular-nums"
                          style={{ color: riskMeta.color }}
                        >
                          {score}/100
                        </span>
                      </div>

                      <p className="line-clamp-2 text-xs leading-relaxed text-slate-300 sm:text-sm">
                        {item.originalMessage || 'No message content'}
                      </p>

                      <p className="font-mono text-[11px] text-slate-400">
                        {formatDate(item.createdAt)} · {entityCount} entities · {matchCount}{' '}
                        historical matches
                      </p>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => setPreviewTarget(item)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>Generate report</span>
                      </Button>

                      <Button
                        type="button"
                        variant="primary"
                        size="sm"
                        onClick={() => handleDownloadPdf(item)}
                      >
                        <FileDown className="h-3.5 w-3.5" />
                        <span>Download PDF</span>
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>

          {pagination.totalPages > 1 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-navy-900/70 px-4 py-3">
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                Page {pagination.page} of {pagination.totalPages}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={pagination.page <= 1}
                  onClick={() => setPage((prev) => Math.max(1, prev - 1))}
                >
                  <ChevronLeft className="h-4 w-4" />
                  <span>Previous</span>
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={pagination.page >= pagination.totalPages}
                  onClick={() =>
                    setPage((prev) => Math.min(pagination.totalPages, prev + 1))
                  }
                >
                  <span>Next</span>
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          )}
        </>
      )}

      <ReportPreviewModal
        investigation={previewTarget}
        onClose={() => setPreviewTarget(null)}
        onDownload={handleDownloadPdf}
      />
    </div>
  );
}
