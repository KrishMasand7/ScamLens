import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Database,
  Fingerprint,
  FolderSearch,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { DeleteInvestigationDialog } from '@/components/investigations/DeleteInvestigationDialog';
import {
  deleteInvestigation,
  fetchInvestigations,
} from '@/services/investigationService';
import { getRiskMeta } from '@/utils/riskStyles';

const PAGE_LIMIT = 10;

const SEVERITY_OPTIONS = [
  { value: '', label: 'All Severities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
];

const SOURCE_OPTIONS = [
  { value: '', label: 'All Sources' },
  { value: 'SMS', label: 'SMS' },
  { value: 'WHATSAPP', label: 'WhatsApp' },
  { value: 'EMAIL', label: 'Email' },
  { value: 'TELEGRAM', label: 'Telegram' },
  { value: 'SOCIAL_MEDIA', label: 'Social Media' },
  { value: 'PHONE_CALL', label: 'Phone Call' },
  { value: 'WEBSITE', label: 'Website' },
  { value: 'OTHER', label: 'Other' },
];

const SORT_OPTIONS = [
  { value: 'date:desc', label: 'Newest first' },
  { value: 'date:asc', label: 'Oldest first' },
  { value: 'score:desc', label: 'Highest score' },
  { value: 'score:asc', label: 'Lowest score' },
];

const SOURCE_LABELS = {
  SMS: 'SMS',
  WHATSAPP: 'WhatsApp',
  EMAIL: 'Email',
  TELEGRAM: 'Telegram',
  SOCIAL_MEDIA: 'Social Media',
  PHONE_CALL: 'Phone Call',
  WEBSITE: 'Website',
  OTHER: 'Other',
};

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

function ListSkeleton() {
  return (
    <Card>
      <CardContent className="space-y-3" aria-label="Loading investigations">
        {[0, 1, 2, 3, 4].map((idx) => (
          <div
            key={idx}
            className="animate-pulse rounded-xl border border-border-subtle bg-navy-950/60 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="h-4 w-36 rounded bg-slate-700/70" />
                <div className="h-4 w-16 rounded bg-slate-800/80" />
              </div>
              <div className="h-5 w-24 rounded-full bg-slate-700/60" />
            </div>
            <div className="mt-3 h-3.5 w-3/4 rounded bg-slate-800/80" />
            <div className="mt-3 flex gap-4">
              <div className="h-3 w-28 rounded bg-slate-800/70" />
              <div className="h-3 w-24 rounded bg-slate-800/70" />
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function InvestigationsPage() {
  const navigate = useNavigate();
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [sortValue, setSortValue] = useState('date:desc');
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

  const [deleteTarget, setDeleteTarget] = useState(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadInvestigations = useCallback(async () => {
    const [sortBy, sortOrder] = sortValue.split(':');
    setIsLoading(true);
    setError('');

    try {
      const response = await fetchInvestigations({
        page,
        limit: PAGE_LIMIT,
        severity: severity || undefined,
        source: source || undefined,
        search: debouncedSearch || undefined,
        sortBy,
        sortOrder,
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
      setError(err?.message || 'Unable to load investigations right now.');
    } finally {
      setIsLoading(false);
    }
  }, [page, severity, source, debouncedSearch, sortValue]);

  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  const hasActiveFilters = Boolean(debouncedSearch || severity || source);

  const handleResetFilters = () => {
    setSearchInput('');
    setDebouncedSearch('');
    setSeverity('');
    setSource('');
    setSortValue('date:desc');
    setPage(1);
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const targetId = deleteTarget.investigationId || deleteTarget._id;
    setIsDeleting(true);
    setDeleteError('');

    try {
      await deleteInvestigation(targetId);
      setDeleteTarget(null);
      if (items.length === 1 && page > 1) {
        setPage((prev) => Math.max(1, prev - 1));
      } else {
        await loadInvestigations();
      }
    } catch (err) {
      setDeleteError(err?.message || 'Failed to delete investigation.');
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Investigations"
        description="Search, filter, and review saved threat assessments."
        actions={
          <Link to="/analyze">
            <Button variant="primary" size="sm">
              <ScanSearch className="h-3.5 w-3.5" />
              <span>Start Investigation</span>
            </Button>
          </Link>
        }
      />

      {/* Search, Filter & Sort Controls */}
      <Card>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="relative md:col-span-5">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search by investigation ID or message text..."
                aria-label="Search investigations"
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

            <div className="md:col-span-2">
              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by severity"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              >
                {SEVERITY_OPTIONS.map((opt) => (
                  <option key={opt.value || 'all-sev'} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <select
                value={source}
                onChange={(e) => {
                  setSource(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by communication source"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              >
                {SOURCE_OPTIONS.map((opt) => (
                  <option key={opt.value || 'all-src'} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-3">
              <select
                value={sortValue}
                onChange={(e) => {
                  setSortValue(e.target.value);
                  setPage(1);
                }}
                aria-label="Sort investigations"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              >
                {SORT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    Sort: {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              {pagination.total} investigation{pagination.total === 1 ? '' : 's'} found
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

      {isLoading && <ListSkeleton />}

      {!isLoading && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Unable to Load Investigations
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
              <FolderSearch className="h-6 w-6" />
            </div>
            <h2 className="text-base font-semibold text-white">
              {hasActiveFilters ? 'No Matching Investigations' : 'No Investigations Yet'}
            </h2>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              {hasActiveFilters
                ? 'No saved investigations match your current search or filter criteria.'
                : 'Analyze a suspicious message, URL, or transaction alert to create your first saved investigation.'}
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
              const sourceLabel =
                SOURCE_LABELS[item.communicationSource] ||
                item.communicationSource ||
                'Other';

              return (
                <Card
                  key={item._id || targetId}
                  className="cursor-pointer hover:border-accent-blue/40 hover:bg-navy-900"
                >
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => navigate(`/investigations/${targetId}`)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        navigate(`/investigations/${targetId}`);
                      }
                    }}
                    className="p-4 sm:p-5 focus:outline-none focus:ring-2 focus:ring-accent-blue/40 rounded-xl"
                  >
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="font-mono text-sm font-semibold text-white">
                            {targetId}
                          </span>
                          <span className="rounded border border-border-subtle bg-navy-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                            {sourceLabel}
                          </span>
                          <span className="text-xs text-slate-400">
                            {formatDate(item.createdAt)}
                          </span>
                        </div>

                        <p className="line-clamp-2 text-sm leading-relaxed text-slate-300">
                          {item.originalMessage || 'No message content'}
                        </p>

                        <div className="flex flex-wrap items-center gap-4 pt-1 text-xs text-slate-400">
                          <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                            <Fingerprint className="h-3.5 w-3.5 text-accent-blue-glow" />
                            {entityCount} {entityCount === 1 ? 'entity' : 'entities'}
                          </span>
                          <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                            <Database className="h-3.5 w-3.5 text-accent-violet-glow" />
                            {matchCount} historical {matchCount === 1 ? 'match' : 'matches'}
                          </span>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center justify-between gap-3 sm:flex-col sm:items-end">
                        <div className="flex items-center gap-3">
                          <span
                            className="font-mono text-lg font-bold tabular-nums"
                            style={{ color: riskMeta.color }}
                          >
                            {score}
                            <span className="text-xs font-normal text-slate-500">/100</span>
                          </span>
                          <RiskBadge level={severityLevel} />
                        </div>

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setDeleteError('');
                            setDeleteTarget(item);
                          }}
                          aria-label={`Delete investigation ${targetId}`}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-border-subtle bg-navy-950/70 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-risk-high/40 hover:bg-risk-high/10 hover:text-risk-high-soft"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>Delete</span>
                        </button>
                      </div>
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>

          {/* Pagination */}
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

      <DeleteInvestigationDialog
        isOpen={Boolean(deleteTarget)}
        investigationId={deleteTarget?.investigationId || deleteTarget?._id}
        isDeleting={isDeleting}
        error={deleteError}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
