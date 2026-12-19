import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Calendar,
  Database,
  Info,
  MessageSquareText,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { fetchIncidentById } from '@/services/incidentService';

const ENTITY_GROUPS = [
  { key: 'urls', label: 'URLs (Inert Text)' },
  { key: 'domains', label: 'Domains (Inert Text)' },
  { key: 'emails', label: 'Email Addresses' },
  { key: 'phoneNumbers', label: 'Phone Numbers' },
  { key: 'paymentHandles', label: 'UPI / Payment Handles' },
  { key: 'cryptoWallets', label: 'Crypto Wallets' },
  { key: 'ipAddresses', label: 'IP Addresses' },
  { key: 'brandMentions', label: 'Impersonated Brands' },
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

function formatDateTime(value) {
  if (!value) return 'Unknown date';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown date';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function IncidentDetailSkeleton() {
  return (
    <div className="space-y-6 animate-pulse" aria-label="Loading incident details">
      <Card className="p-6">
        <div className="h-5 w-72 rounded bg-slate-700/70" />
        <div className="mt-3 h-4 w-48 rounded bg-slate-800/80" />
        <div className="mt-5 h-16 w-full rounded bg-slate-800/70" />
      </Card>
      <Card className="p-6">
        <div className="h-4 w-44 rounded bg-slate-700/60" />
        <div className="mt-4 h-28 w-full rounded bg-slate-800/70" />
      </Card>
    </div>
  );
}

export function IncidentDetailPage() {
  const { id } = useParams();
  const [incident, setIncident] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');
  const [isNotFound, setIsNotFound] = useState(false);

  const loadIncident = useCallback(async () => {
    if (!id) {
      setIsNotFound(true);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    setError('');
    setIsNotFound(false);

    try {
      const response = await fetchIncidentById(id);
      const data = response?.data ?? null;
      if (!data) {
        setIsNotFound(true);
        setIncident(null);
      } else {
        setIncident(data);
      }
    } catch (err) {
      const msg = err?.message || 'Unable to load incident details.';
      setIncident(null);
      if (/not found/i.test(msg)) {
        setIsNotFound(true);
      } else {
        setError(msg);
      }
    } finally {
      setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  const indicators = Array.isArray(incident?.threatIndicators)
    ? incident.threatIndicators
    : [];
  const entities = incident?.extractedEntities || {};
  const populatedGroups = ENTITY_GROUPS.filter(
    (g) => Array.isArray(entities[g.key]) && entities[g.key].length > 0
  );

  return (
    <div className="space-y-6 animate-slide-up">
      <div>
        <Link to="/incidents">
          <Button variant="secondary" size="sm">
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Historical Incidents</span>
          </Button>
        </Link>
      </div>

      {isLoading && <IncidentDetailSkeleton />}

      {!isLoading && isNotFound && (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-risk-medium/30 bg-risk-medium/10 text-risk-medium-soft">
              <Database className="h-6 w-6" />
            </div>
            <h1 className="text-lg font-semibold text-white">Incident Not Found</h1>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              No historical incident record was found for{' '}
              <span className="font-mono text-slate-200">{id || 'that ID'}</span>.
            </p>
            <div className="mt-5">
              <Link to="/incidents">
                <Button variant="secondary" size="sm">
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to Historical Incidents</span>
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {!isLoading && !isNotFound && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h1 className="text-sm font-semibold text-white">
                  Unable to Load Historical Incident
                </h1>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={loadIncident}
              className="self-start sm:self-auto"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !isNotFound && !error && incident && (
        <div className="space-y-6 animate-fade-in">
          <Card elevated>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-accent-blue-glow">
                    {incident.incidentId}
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
                <h1 className="text-lg font-semibold text-white">
                  {incident.incidentTitle}
                </h1>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Calendar className="h-3.5 w-3.5 text-slate-500" />
                    {formatDateTime(incident.timestamp || incident.createdAt)}
                  </span>
                  {incident.communicationSource && (
                    <>
                      <span>•</span>
                      <span>Source: {incident.communicationSource}</span>
                    </>
                  )}
                </div>
              </div>
              <RiskBadge
                level={String(incident.severity || 'HIGH').toUpperCase()}
                className="self-start sm:self-auto"
              />
            </CardHeader>

            <CardContent className="space-y-4">
              <p className="text-sm leading-relaxed text-slate-200">
                {incident.description}
              </p>

              {incident.isDemoData && (
                <div className="flex items-center gap-2 rounded-lg border border-risk-medium/30 bg-risk-medium/10 px-3 py-2 text-xs text-risk-medium-soft">
                  <Info className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    {incident.demoLabel ||
                      'DEMONSTRATION DATA - FICTIONAL SCAM INCIDENT'}
                  </span>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex items-center gap-2">
              <MessageSquareText className="h-4 w-4 text-accent-blue-glow" />
              <div>
                <h2 className="text-base font-semibold text-white">
                  Sample Scam Communication
                </h2>
                <p className="text-xs text-slate-400">
                  Rendered strictly as plain inert text; URLs and domains are never clickable.
                </p>
              </div>
            </CardHeader>
            <CardContent>
              <pre className="whitespace-pre-wrap break-words rounded-xl border border-border-subtle bg-navy-950/80 p-4 font-mono text-sm leading-relaxed text-slate-100">
                {incident.sampleCommunication || 'No sample communication recorded.'}
              </pre>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card>
              <CardHeader className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-accent-blue-glow" />
                <h2 className="text-base font-semibold text-white">
                  Extracted Identifiers (Inert Text)
                </h2>
              </CardHeader>
              <CardContent className="space-y-3">
                {populatedGroups.length === 0 ? (
                  <p className="text-xs text-slate-400">
                    No extracted identifiers recorded on this incident.
                  </p>
                ) : (
                  populatedGroups.map((group) => (
                    <div
                      key={group.key}
                      className="rounded-xl border border-border-subtle bg-navy-950/60 p-3.5"
                    >
                      <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                        {group.label}
                      </p>
                      <div className="mt-2 flex flex-wrap gap-2">
                        {entities[group.key].map((val, idx) => (
                          <code
                            key={`${group.key}-${val}-${idx}`}
                            className="break-all rounded-md border border-border-subtle bg-navy-900 px-2.5 py-1 font-mono text-xs text-slate-100"
                          >
                            {val}
                          </code>
                        ))}
                      </div>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-risk-medium-soft" />
                <h2 className="text-base font-semibold text-white">
                  Threat Indicators
                </h2>
              </CardHeader>
              <CardContent>
                {indicators.length === 0 ? (
                  <p className="text-xs text-slate-400">
                    No threat indicators listed.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {indicators.map((indicator, idx) => (
                      <li
                        key={`${indicator}-${idx}`}
                        className="flex items-start gap-2.5 rounded-lg border border-border-subtle bg-navy-950/60 px-3 py-2.5 text-sm text-slate-200"
                      >
                        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-risk-medium-soft" />
                        <span>{indicator}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
