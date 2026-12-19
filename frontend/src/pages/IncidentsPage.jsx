import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  Calendar,
  ChevronLeft,
  ChevronRight,
  Database,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { fetchIncidents } from '@/services/incidentService';

const CATEGORY_OPTIONS = [
  { value: '', label: 'All Categories' },
  { value: 'PHISHING', label: 'Phishing' },
  { value: 'IMPERSONATION', label: 'Impersonation' },
  { value: 'CRYPTO_SCAM', label: 'Crypto Scam' },
  { value: 'JOB_SCAM', label: 'Job Scam' },
  { value: 'TECH_SUPPORT', label: 'Tech Support' },
  { value: 'INVESTMENT_FRAUD', label: 'Investment Fraud' },
  { value: 'PAYMENT_FRAUD', label: 'Payment Fraud' },
  { value: 'DELIVERY_SCAM', label: 'Delivery Scam' },
  { value: 'ROMANCE_SCAM', label: 'Romance Scam' },
  { value: 'LOTTERY_SCAM', label: 'Lottery Scam' },
];

const SEVERITY_OPTIONS = [
  { value: '', label: 'All Severities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
];

function formatCategory(value) {
  if (!value) return 'Unknown';
  return String(value)
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function countIncidentEntities(entities = {}) {
  return Object.values(entities || {}).reduce(
    (sum, list) => sum + (Array.isArray(list) ? list.length : 0),
    0
  );
}

function IncidentsSkeleton() {
  return (
    <div className="space-y-3" aria-label="Loading historical incidents">
      {[0, 1, 2, 3].map((idx) => (
        <Card key={idx} className="p-5">
          <div className="animate-pulse space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="h-4 w-64 rounded bg-slate-700/70" />
              <div className="h-5 w-28 rounded-full bg-slate-700/60" />
            </div>
            <div className="h-3.5 w-full rounded bg-slate-800/80" />
            <div className="h-3 w-48 rounded bg-slate-800/70" />
          </div>
        </Card>
      ))}
    </div>
  );
}

export function IncidentsPage() {
  const navigate = useNavigate();
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [page, setPage] = useState(1);

  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadIncidents = useCallback(async () => {
    setIsLoading(true);
    setError('');
    try {
      const response = await fetchIncidents({
        page,
        limit: 20,
        category: category || undefined,
        severity: severity || undefined,
        search: debouncedSearch || undefined,
      });
      const payload = response?.data;
      setItems(Array.isArray(payload?.items) ? payload.items : []);
      setPagination(
        payload?.pagination || {
          page,
          limit: 20,
          total: 0,
          totalPages: 1,
        }
      );
    } catch (err) {
      setItems([]);
      setError(err?.message || 'Unable to load historical incidents right now.');
    } finally {
      setIsLoading(false);
    }
  }, [page, category, severity, debouncedSearch]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const hasActiveFilters = Boolean(debouncedSearch || category || severity);

  const handleResetFilters = () => {
    setSearchInput('');
    setDebouncedSearch('');
    setCategory('');
    setSeverity('');
    setPage(1);
  };

  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Historical Incidents"
        description="Seeded demonstration scam database used for real identifier correlation."
      />

      {/* Search & Filters */}
      <Card>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="relative md:col-span-6">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search by incident ID, title, description, or sample text..."
                aria-label="Search historical incidents"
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

            <div className="md:col-span-3">
              <select
                value={category}
                onChange={(e) => {
                  setCategory(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by scam category"
                className="h-10 w-full rounded-lg border border-border-default bg-navy-950 px-3 text-sm text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
              >
                {CATEGORY_OPTIONS.map((opt) => (
                  <option key={opt.value || 'all-cat'} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-3">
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
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              {pagination.total} incident{pagination.total === 1 ? '' : 's'} in database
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

      {isLoading && <IncidentsSkeleton />}

      {!isLoading && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Unable to Load Historical Incidents
                </h2>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={loadIncidents}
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
              <Database className="h-6 w-6" />
            </div>
            <h2 className="text-base font-semibold text-white">
              {hasActiveFilters ? 'No Matching Incidents' : 'No Historical Incidents Found'}
            </h2>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              {hasActiveFilters
                ? 'No demonstration incidents match your current search or filter criteria.'
                : 'No historical scam incidents are currently stored in the database.'}
            </p>
            {hasActiveFilters && (
              <div className="mt-5">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={handleResetFilters}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Clear Filters</span>
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && items.length > 0 && (
        <>
          <div className="space-y-3">
            {items.map((incident) => {
              const targetId = incident.incidentId || incident._id;
              const entityCount = countIncidentEntities(incident.extractedEntities);

              return (
                <Card
                  key={incident._id || targetId}
                  className="cursor-pointer hover:border-accent-blue/40 hover:bg-navy-900"
                >
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => navigate(`/incidents/${targetId}`)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        navigate(`/incidents/${targetId}`);
                      }
                    }}
                    className="rounded-xl p-4 sm:p-5 focus:outline-none focus:ring-2 focus:ring-accent-blue/40"
                  >
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-accent-blue-glow">
                            {targetId}
                          </span>
                          <span className="rounded-full border border-accent-violet/35 bg-accent-violet/10 px-2.5 py-0.5 font-mono text-[11px] text-accent-violet-glow">
                            {formatCategory(incident.scamCategory)}
                          </span>
                          {incident.isDemoData && (
                            <span className="rounded-full border border-risk-medium/40 bg-risk-medium/10 px-2.5 py-0.5 font-mono text-[11px] text-risk-medium-soft">
                              Demonstration Data
                            </span>
                          )}
                        </div>

                        <h2 className="text-base font-semibold text-white">
                          {incident.incidentTitle}
                        </h2>

                        <p className="line-clamp-2 text-sm leading-relaxed text-slate-300">
                          {incident.description}
                        </p>

                        <div className="flex flex-wrap items-center gap-4 pt-1 text-xs text-slate-400">
                          <span className="inline-flex items-center gap-1.5">
                            <Calendar className="h-3.5 w-3.5 text-slate-500" />
                            {formatDate(incident.timestamp || incident.createdAt)}
                          </span>
                          <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                            <ShieldAlert className="h-3.5 w-3.5 text-accent-blue-glow" />
                            {entityCount} tracked {entityCount === 1 ? 'identifier' : 'identifiers'}
                          </span>
                        </div>
                      </div>

                      <div className="shrink-0 self-start">
                        <RiskBadge level={String(incident.severity || 'HIGH').toUpperCase()} />
                      </div>
                    </div>
                  </div>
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
    </div>
  );
}
