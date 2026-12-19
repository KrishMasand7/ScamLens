import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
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
  AlertCircle,
  ArrowRight,
  ClipboardPaste,
  Database,
  FileSearch,
  Fingerprint,
  Flame,
  Gauge,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { StatCard } from '@/components/ui/StatCard';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { EmptyState } from '@/components/common/EmptyState';
import { fetchDashboardStats } from '@/services/dashboardService';
import { maskSensitiveEntityValue } from '@/utils/pdfReportGenerator';
import { getRiskMeta } from '@/utils/riskStyles';

const HOW_IT_WORKS_STEPS = [
  {
    title: 'Paste evidence',
    description:
      'Submit suspicious SMS, WhatsApp, email, or transaction text for inspection.',
    icon: ClipboardPaste,
  },
  {
    title: 'Extract and score',
    description:
      'Inert indicators are extracted and evaluated against deterministic threat rules.',
    icon: ShieldAlert,
  },
  {
    title: 'AI insight',
    description:
      'Review plain-language scam tactics, score context, and recommended safety actions.',
    icon: Sparkles,
  },
];

const SEVERITY_CHART_META = [
  { key: 'CRITICAL', name: 'Critical', color: '#DC2626' },
  { key: 'HIGH', name: 'High', color: '#EF4444' },
  { key: 'MEDIUM', name: 'Medium', color: '#F59E0B' },
  { key: 'LOW', name: 'Low', color: '#10B981' },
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

function formatDateTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function DashboardSkeleton() {
  return (
    <div className="space-y-6" aria-label="Loading dashboard metrics">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        {[0, 1, 2, 3, 4].map((idx) => (
          <Card key={idx} className="p-5">
            <div className="flex items-start justify-between gap-3 animate-pulse">
              <div className="flex-1 space-y-2.5">
                <div className="h-3 w-24 rounded bg-slate-700/60" />
                <div className="h-7 w-16 rounded bg-slate-700/80" />
                <div className="h-3 w-32 rounded bg-slate-800/80" />
              </div>
              <div className="h-10 w-10 rounded-lg bg-slate-800/80" />
            </div>
          </Card>
        ))}
      </div>

      <Card className="p-5">
        <div className="animate-pulse space-y-3">
          <div className="h-4 w-56 rounded bg-slate-700/60" />
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {[0, 1, 2].map((idx) => (
              <div
                key={idx}
                className="h-20 rounded-xl border border-border-subtle bg-navy-950/60"
              />
            ))}
          </div>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {[0, 1].map((idx) => (
          <Card key={idx} className="p-5">
            <div className="animate-pulse space-y-4">
              <div className="h-4 w-48 rounded bg-slate-700/60" />
              <div className="h-56 rounded-xl border border-border-subtle bg-navy-950/60" />
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) return null;
  const item = payload[0];
  const title = label || item?.name || item?.payload?.label || '';
  return (
    <div className="rounded-lg border border-border-default bg-navy-900/95 px-3 py-2 text-xs shadow-panel">
      <p className="font-medium text-white">{title}</p>
      <p className="mt-0.5 font-mono text-accent-blue-glow tabular-nums">
        {Number(item.value ?? 0).toLocaleString()} investigation
        {Number(item.value) === 1 ? '' : 's'}
      </p>
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const [stats, setStats] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  const loadStats = useCallback(async () => {
    setIsLoading(true);
    setError('');
    try {
      const response = await fetchDashboardStats();
      const payload = response?.data ?? null;
      if (!payload) {
        throw new Error('Dashboard statistics returned an empty response.');
      }
      setStats(payload);
    } catch (err) {
      setStats(null);
      setError(
        err?.message || 'Unable to load dashboard statistics right now.'
      );
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const totals = stats?.totals ?? {};
  const threatMetrics = stats?.threatMetrics ?? {};
  const severityBreakdown = useMemo(
    () => threatMetrics.severityBreakdown ?? {},
    [threatMetrics.severityBreakdown]
  );

  const totalInvestigations = Number(totals.investigations ?? 0);
  const highCount = Number(severityBreakdown.HIGH ?? 0);
  const criticalCount = Number(severityBreakdown.CRITICAL ?? 0);
  const highRiskInvestigations = highCount + criticalCount;
  const avgThreatScore = Number(threatMetrics.averageThreatScore ?? 0);
  const highestThreatScore = Number(threatMetrics.highestThreatScore ?? 0);
  const extractedEntities = Number(totals.extractedEntities ?? 0);
  const demoIncidents = Number(totals.demoIncidents ?? 0);

  const recentInvestigations = Array.isArray(stats?.recentInvestigations)
    ? stats.recentInvestigations
    : [];
  const highestRiskRecent = Array.isArray(stats?.highestRiskRecentInvestigations)
    ? stats.highestRiskRecentInvestigations
    : [];
  const topEntities = Array.isArray(stats?.topEntities) ? stats.topEntities : [];

  const severityChartData = useMemo(
    () =>
      SEVERITY_CHART_META.map((item) => ({
        name: item.name,
        key: item.key,
        value: Number(severityBreakdown[item.key] ?? 0),
        color: item.color,
      })),
    [severityBreakdown]
  );

  const sourceChartData = useMemo(() => {
    const raw = Array.isArray(stats?.distributions?.bySource)
      ? stats.distributions.bySource
      : [];
    return raw
      .map((row) => ({
        source: row.source,
        label: SOURCE_LABELS[row.source] || row.source || 'Other',
        count: Number(row.count ?? 0),
      }))
      .filter((row) => row.count > 0)
      .sort((a, b) => b.count - a.count);
  }, [stats]);

  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader
        title="Security Operations Overview"
        description="Live threat intelligence summary, telemetry distributions, and evidence triage workspace."
        actions={
          <Link to="/analyze">
            <Button variant="primary" size="sm">
              <ScanSearch className="h-3.5 w-3.5" />
              <span>Start Investigation</span>
            </Button>
          </Link>
        }
      />

      {isLoading && <DashboardSkeleton />}

      {!isLoading && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Unable to Load Dashboard Statistics
                </h2>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={loadStats}
              className="self-start sm:self-auto"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && stats && (
        <>
          {/* KPI Stat Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
            <StatCard
              title="Total Investigations"
              value={totalInvestigations.toLocaleString()}
              subtitle="Analyzed communications"
              icon={FileSearch}
              accent="blue"
            />
            <StatCard
              title="High-Risk Investigations"
              value={highRiskInvestigations.toLocaleString()}
              subtitle={`${highCount.toLocaleString()} High · ${criticalCount.toLocaleString()} Critical`}
              icon={ShieldAlert}
              accent="high"
            />
            <StatCard
              title="Average Threat Score"
              value={`${avgThreatScore}`}
              subtitle={`Peak score: ${highestThreatScore} / 100`}
              icon={Gauge}
              accent="medium"
            />
            <StatCard
              title="Extracted Entities"
              value={extractedEntities.toLocaleString()}
              subtitle="Tracked IOCs & identifiers"
              icon={Fingerprint}
              accent="violet"
            />
            <StatCard
              title="Demo Data"
              value={demoIncidents.toLocaleString()}
              subtitle="Demonstration incidents in database"
              icon={Database}
              accent="low"
            />
          </div>

          {totalInvestigations === 0 ? (
            <EmptyState
              icon={ScanSearch}
              title="No Investigations Yet"
              description="Submit a suspicious SMS, WhatsApp, email, or transaction alert in Evidence Analyzer to run your first threat assessment and populate live SOC charts."
            />
          ) : (
            <>
              {/* Highest-Risk Recent Investigations Strip */}
              <Card>
                <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex items-center gap-2">
                    <Flame className="h-4 w-4 text-risk-high-soft" />
                    <div>
                      <h2 className="text-sm font-semibold text-white">
                        Highest-risk recent investigations
                      </h2>
                      <p className="text-xs text-slate-400">
                        Top High and Critical threat assessments recorded in the database.
                      </p>
                    </div>
                  </div>
                  <Link
                    to="/investigations"
                    className="inline-flex items-center gap-1 text-xs font-medium text-accent-blue-glow hover:underline"
                  >
                    <span>View all investigations</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </CardHeader>
                <CardContent>
                  {highestRiskRecent.length === 0 ? (
                    <p className="rounded-lg border border-border-subtle bg-navy-950/60 px-4 py-3 text-xs text-slate-400">
                      No High or Critical investigations have been recorded yet.
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                      {highestRiskRecent.map((item) => {
                        const sev = String(item.threatSeverity || 'HIGH').toUpperCase();
                        const meta = getRiskMeta(sev);
                        const invId = item.investigationId;
                        return (
                          <Link
                            key={item._id || invId}
                            to={`/investigations/${encodeURIComponent(invId)}`}
                            className="group rounded-xl border border-border-subtle bg-navy-950/70 p-3.5 transition-colors hover:border-risk-high/45 hover:bg-navy-900"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate font-mono text-xs font-semibold text-white group-hover:text-accent-blue-glow">
                                {invId}
                              </span>
                              <span
                                className="font-mono text-sm font-bold tabular-nums"
                                style={{ color: meta.color }}
                              >
                                {item.threatScore}
                              </span>
                            </div>
                            <div className="mt-2 flex items-center justify-between gap-2">
                              <RiskBadge level={sev} />
                              <span className="font-mono text-[10px] text-slate-400">
                                {SOURCE_LABELS[item.communicationSource] ||
                                  item.communicationSource}
                              </span>
                            </div>
                            <p className="mt-2 text-[11px] text-slate-500">
                              {formatDateTime(item.createdAt)}
                            </p>
                          </Link>
                        );
                      })}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Charts Row: Severity Distribution & Communication Source Breakdown */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <h2 className="text-sm font-semibold text-white">
                      Threat Severity Distribution
                    </h2>
                    <p className="text-xs text-slate-400">
                      Breakdown of analyzed investigations by severity tier.
                    </p>
                  </CardHeader>
                  <CardContent>
                    <div className="h-64 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={severityChartData}
                            dataKey="value"
                            nameKey="name"
                            cx="50%"
                            cy="50%"
                            innerRadius={56}
                            outerRadius={88}
                            paddingAngle={3}
                            stroke="rgba(5, 8, 20, 0.8)"
                            strokeWidth={2}
                          >
                            {severityChartData.map((entry) => (
                              <Cell key={entry.key} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip content={<ChartTooltip />} />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
                      {severityChartData.map((entry) => (
                        <div
                          key={entry.key}
                          className="flex items-center justify-between rounded-lg border border-border-subtle bg-navy-950/60 px-2.5 py-1.5 text-xs"
                        >
                          <span className="inline-flex items-center gap-1.5 text-slate-300">
                            <span
                              className="h-2 w-2 rounded-full"
                              style={{ backgroundColor: entry.color }}
                            />
                            {entry.name}
                          </span>
                          <span className="font-mono font-semibold text-white tabular-nums">
                            {entry.value}
                          </span>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <h2 className="text-sm font-semibold text-white">
                      Communication Source Breakdown
                    </h2>
                    <p className="text-xs text-slate-400">
                      Distribution of investigated evidence by channel.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {sourceChartData.length === 0 ? (
                      <p className="py-12 text-center text-xs text-slate-400">
                        No communication source metrics available.
                      </p>
                    ) : (
                      <div className="h-72 w-full">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart
                            data={sourceChartData}
                            margin={{ top: 10, right: 16, left: -12, bottom: 8 }}
                          >
                            <CartesianGrid
                              strokeDasharray="3 3"
                              stroke="rgba(148, 163, 184, 0.12)"
                              vertical={false}
                            />
                            <XAxis
                              dataKey="label"
                              tick={{ fill: '#94A3B8', fontSize: 11 }}
                              axisLine={{ stroke: 'rgba(148, 163, 184, 0.2)' }}
                              tickLine={false}
                            />
                            <YAxis
                              allowDecimals={false}
                              tick={{ fill: '#94A3B8', fontSize: 11 }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              content={<ChartTooltip />}
                              cursor={{ fill: 'rgba(59, 130, 246, 0.08)' }}
                            />
                            <Bar
                              dataKey="count"
                              name="Investigations"
                              fill="#3B82F6"
                              radius={[6, 6, 0, 0]}
                              maxBarSize={48}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </div>

              {/* Recent Investigations & Top Recurring Entities */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader className="flex items-center justify-between gap-2">
                    <div>
                      <h2 className="text-sm font-semibold text-white">
                        Recent Investigations
                      </h2>
                      <p className="text-xs text-slate-400">
                        Click any case to open its full forensic assessment.
                      </p>
                    </div>
                    <Link
                      to="/investigations"
                      className="text-xs font-medium text-accent-blue-glow hover:underline"
                    >
                      All cases
                    </Link>
                  </CardHeader>
                  <CardContent className="space-y-2.5">
                    {recentInvestigations.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        No recent investigations recorded.
                      </p>
                    ) : (
                      recentInvestigations.map((item) => {
                        const invId = item.investigationId;
                        const sev = String(item.threatSeverity || 'LOW').toUpperCase();
                        const meta = getRiskMeta(sev);
                        return (
                          <button
                            key={item._id || invId}
                            type="button"
                            onClick={() =>
                              navigate(`/investigations/${encodeURIComponent(invId)}`)
                            }
                            className="w-full rounded-xl border border-border-subtle bg-navy-950/60 p-3.5 text-left transition-colors hover:border-accent-blue/40 hover:bg-navy-900"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-xs font-semibold text-white">
                                  {invId}
                                </span>
                                <span className="rounded border border-border-subtle bg-navy-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                  {SOURCE_LABELS[item.communicationSource] ||
                                    item.communicationSource}
                                </span>
                              </div>
                              <div className="flex items-center gap-2">
                                <span
                                  className="font-mono text-xs font-bold tabular-nums"
                                  style={{ color: meta.color }}
                                >
                                  {item.threatScore}/100
                                </span>
                                <RiskBadge level={sev} />
                              </div>
                            </div>
                            {item.originalMessage && (
                              <p className="mt-1.5 line-clamp-1 text-xs text-slate-400">
                                {item.originalMessage}
                              </p>
                            )}
                            <p className="mt-1 text-[11px] text-slate-500">
                              {formatDateTime(item.createdAt)}
                            </p>
                          </button>
                        );
                      })
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="flex items-center justify-between gap-2">
                    <div>
                      <h2 className="text-sm font-semibold text-white">
                        Top Recurring Entities
                      </h2>
                      <p className="text-xs text-slate-400">
                        Most frequent IOCs correlated across investigations and incidents.
                      </p>
                    </div>
                    <Link
                      to="/threat-graph"
                      className="text-xs font-medium text-accent-violet-glow hover:underline"
                    >
                      Open graph
                    </Link>
                  </CardHeader>
                  <CardContent className="space-y-2.5">
                    {topEntities.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        No extracted entities recorded yet.
                      </p>
                    ) : (
                      topEntities.map((entity) => {
                        const sev = String(entity.riskSeverity || 'LOW').toUpperCase();
                        const maskedVal = maskSensitiveEntityValue(
                          entity.type,
                          entity.displayValue
                        );
                        return (
                          <div
                            key={entity._id || entity.entityId}
                            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-subtle bg-navy-950/60 px-3.5 py-2.5"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="rounded border border-border-subtle bg-navy-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                                  {entity.type}
                                </span>
                                {entity.isDemoData && (
                                  <span className="rounded-full border border-risk-medium/40 bg-risk-medium/10 px-2 py-0.5 font-mono text-[10px] text-risk-medium-soft">
                                    Demo
                                  </span>
                                )}
                              </div>
                              <code className="mt-1 block truncate font-mono text-xs text-slate-100">
                                {maskedVal}
                              </code>
                            </div>

                            <div className="flex shrink-0 items-center gap-2.5">
                              <span className="font-mono text-xs text-accent-blue-glow tabular-nums">
                                {Number(entity.occurrenceCount ?? 1)}×
                              </span>
                              <RiskBadge level={sev} />
                            </div>
                          </div>
                        );
                      })
                    )}
                  </CardContent>
                </Card>
              </div>
            </>
          )}
        </>
      )}

      {/* How ScamLens works */}
      <Card>
        <CardHeader>
          <h2 className="text-sm font-semibold text-white">How ScamLens works</h2>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {HOW_IT_WORKS_STEPS.map((step) => {
              const Icon = step.icon;
              return (
                <div
                  key={step.title}
                  className="rounded-xl border border-border-subtle bg-navy-950/60 p-4"
                >
                  <div className="mb-2.5 flex items-center gap-2.5">
                    <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-accent-blue/25 bg-accent-blue/10 text-accent-blue-glow">
                      <Icon className="h-4 w-4" />
                    </div>
                    <h3 className="text-sm font-semibold text-white">
                      {step.title}
                    </h3>
                  </div>
                  <p className="text-xs leading-relaxed text-slate-400">
                    {step.description}
                  </p>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
