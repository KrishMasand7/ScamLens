import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Calendar,
  Database,
  FileDown,
  FileSearch,
  Info,
  MessageSquareText,
  Network,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { AiExplanationSlot } from '@/components/analyze/AiExplanationSlot';
import { ExtractedEvidencePanel } from '@/components/analyze/ExtractedEvidencePanel';
import { DetectedIndicatorsPanel } from '@/components/analyze/DetectedIndicatorsPanel';
import { DeleteInvestigationDialog } from '@/components/investigations/DeleteInvestigationDialog';
import { InvestigationChatPanel } from '@/components/investigations/InvestigationChatPanel';
import {
  deleteInvestigation,
  fetchInvestigationById,
} from '@/services/investigationService';
import { downloadInvestigationPdf } from '@/utils/pdfReportGenerator';
import { getRiskMeta } from '@/utils/riskStyles';
import { cn } from '@/utils/cn';

const METER_FILL_CLASSES = {
  CRITICAL: 'bg-gradient-to-r from-risk-high to-red-600 shadow-glow-high',
  HIGH: 'bg-gradient-to-r from-risk-medium to-risk-high shadow-glow-high',
  MEDIUM: 'bg-gradient-to-r from-accent-blue to-risk-medium',
  LOW: 'bg-gradient-to-r from-risk-low to-emerald-400',
};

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

const ENTITY_TYPE_LABELS = {
  DOMAIN: 'Domain',
  URL: 'URL',
  EMAIL: 'Email',
  PHONE: 'Phone Number',
  PHONE_NUMBER: 'Phone Number',
  CRYPTO_WALLET: 'Crypto Wallet',
  UPI_ID: 'UPI ID',
  PAYMENT_HANDLE: 'Payment Handle',
  IP_ADDRESS: 'IP Address',
};

function formatCategory(value) {
  if (!value) return 'Unknown';
  return String(value)
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

function resolveMatchedEntities(match) {
  if (Array.isArray(match?.matchedEntities) && match.matchedEntities.length > 0) {
    return match.matchedEntities;
  }
  const ids = Array.isArray(match?.matchedIdentifiers) ? match.matchedIdentifiers : [];
  return ids.map((value) => ({
    value,
    entityType: '',
    sharedIncidentCount: 1,
    reason: `Matched normalized identifier against incident ${match.incidentId}.`,
  }));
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

function DetailSkeleton() {
  return (
    <div className="space-y-6 animate-pulse" aria-label="Loading investigation details">
      <Card className="p-6">
        <div className="flex items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="h-5 w-44 rounded bg-slate-700/70" />
            <div className="h-3.5 w-64 rounded bg-slate-800/80" />
          </div>
          <div className="h-6 w-24 rounded-full bg-slate-700/60" />
        </div>
        <div className="mt-6 h-10 w-24 rounded bg-slate-700/70" />
        <div className="mt-4 h-3 w-full rounded-full bg-slate-800/80" />
      </Card>
      <Card className="p-6">
        <div className="h-4 w-48 rounded bg-slate-700/60" />
        <div className="mt-4 h-24 w-full rounded-lg bg-slate-800/70" />
      </Card>
      <Card className="p-6">
        <div className="h-4 w-48 rounded bg-slate-700/60" />
        <div className="mt-4 h-36 w-full rounded-lg bg-slate-800/70" />
      </Card>
    </div>
  );
}

export function InvestigationDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [investigation, setInvestigation] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');
  const [isNotFound, setIsNotFound] = useState(false);

  const [showDeleteDialog, setShowDeleteDialog] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const loadInvestigation = useCallback(async () => {
    if (!id) {
      setIsNotFound(true);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    setError('');
    setIsNotFound(false);

    try {
      const response = await fetchInvestigationById(id);
      const data = response?.data ?? null;
      if (!data) {
        setIsNotFound(true);
        setInvestigation(null);
      } else {
        setInvestigation(data);
      }
    } catch (err) {
      const msg = err?.message || 'Unable to load investigation details.';
      setInvestigation(null);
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
    loadInvestigation();
  }, [loadInvestigation]);

  const handleConfirmDelete = async () => {
    if (!investigation) return;
    const targetId = investigation.investigationId || investigation._id || id;
    setIsDeleting(true);
    setDeleteError('');
    try {
      await deleteInvestigation(targetId);
      navigate('/investigations');
    } catch (err) {
      setDeleteError(err?.message || 'Failed to delete investigation.');
      setIsDeleting(false);
    }
  };

  const score = Math.max(0, Math.min(100, Number(investigation?.threatScore) || 0));
  const severity = String(investigation?.threatSeverity || 'LOW').toUpperCase();
  const riskMeta = getRiskMeta(severity);
  const meterFill = METER_FILL_CLASSES[severity] || METER_FILL_CLASSES.LOW;
  const isLow = severity === 'LOW';
  const sourceLabel =
    SOURCE_LABELS[investigation?.communicationSource] ||
    investigation?.communicationSource ||
    'Other';
  const historicalMatches = Array.isArray(investigation?.historicalMatches)
    ? investigation.historicalMatches
    : [];

  return (
    <div className="space-y-6 animate-slide-up">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/investigations">
          <Button variant="secondary" size="sm">
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Investigations</span>
          </Button>
        </Link>

        {!isLoading && investigation && (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => downloadInvestigationPdf(investigation)}
            >
              <FileDown className="h-3.5 w-3.5" />
              <span>Download Report</span>
            </Button>
            <Link
              to={`/threat-graph?investigation=${encodeURIComponent(
                investigation.investigationId || id
              )}`}
            >
              <Button variant="secondary" size="sm">
                <Network className="h-3.5 w-3.5" />
                <span>View Network</span>
              </Button>
            </Link>
            <Button
              type="button"
              variant="danger"
              size="sm"
              onClick={() => {
                setDeleteError('');
                setShowDeleteDialog(true);
              }}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Delete Investigation</span>
            </Button>
          </div>
        )}
      </div>

      {isLoading && <DetailSkeleton />}

      {!isLoading && isNotFound && (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-risk-medium/30 bg-risk-medium/10 text-risk-medium-soft">
              <FileSearch className="h-6 w-6" />
            </div>
            <h1 className="text-lg font-semibold text-white">
              Investigation Not Found
            </h1>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              No investigation record was found for{' '}
              <span className="font-mono text-slate-200">{id || 'that ID'}</span>. It
              may have been deleted or the link is invalid.
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              <Link to="/investigations">
                <Button variant="secondary" size="sm">
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to Investigations</span>
                </Button>
              </Link>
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

      {!isLoading && !isNotFound && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h1 className="text-sm font-semibold text-white">
                  Unable to Load Investigation
                </h1>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={loadInvestigation}
              className="self-start sm:self-auto"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !isNotFound && !error && investigation && (
        <div className="space-y-6 animate-fade-in">
          {/* Header + Score Meter */}
          <Card elevated>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <div
                  className={cn(
                    'flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border',
                    isLow
                      ? 'border-risk-low/30 bg-risk-low/10 text-risk-low-soft'
                      : 'border-risk-high/30 bg-risk-high/10 text-risk-high-soft'
                  )}
                >
                  {isLow ? (
                    <ShieldCheck className="h-5 w-5" />
                  ) : (
                    <ShieldAlert className="h-5 w-5" />
                  )}
                </div>
                <div>
                  <h1 className="font-mono text-lg font-semibold text-white">
                    {investigation.investigationId || id}
                  </h1>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Calendar className="h-3.5 w-3.5 text-slate-500" />
                      {formatDateTime(investigation.createdAt)}
                    </span>
                    <span>•</span>
                    <span>Source: {sourceLabel}</span>
                    {investigation.riskCategory && (
                      <>
                        <span>•</span>
                        <span>Category: {investigation.riskCategory}</span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <RiskBadge level={severity} className="self-start sm:self-auto" />
            </CardHeader>

            <CardContent className="space-y-5">
              <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
                <div>
                  <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                    Threat Score
                  </span>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span
                      className="text-4xl font-bold tracking-tight tabular-nums"
                      style={{ color: riskMeta.color }}
                    >
                      {score}
                    </span>
                    <span className="font-mono text-sm text-slate-400">/ 100</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] text-slate-400">
                  <span>0–24 Low</span>
                  <span>25–49 Medium</span>
                  <span>50–74 High</span>
                  <span>75–100 Critical</span>
                </div>
              </div>

              <div className="space-y-2">
                <div
                  className="h-3 w-full overflow-hidden rounded-full border border-border-subtle bg-navy-950/90"
                  role="progressbar"
                  aria-valuenow={score}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label="Threat score meter"
                >
                  <div
                    className={cn(
                      'h-full rounded-full transition-all duration-500 ease-out',
                      meterFill
                    )}
                    style={{ width: `${score}%` }}
                  />
                </div>
                <div className="flex justify-between font-mono text-[10px] text-slate-500">
                  <span>0</span>
                  <span>25</span>
                  <span>50</span>
                  <span>75</span>
                  <span>100</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border-subtle bg-navy-950/50 px-3 py-2 text-xs text-slate-400">
                <div className="flex items-center gap-2">
                  <Info className="h-3.5 w-3.5 shrink-0 text-accent-blue-glow" />
                  <span>Heuristic score, not a validated fraud probability.</span>
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => downloadInvestigationPdf(investigation)}
                >
                  <FileDown className="h-3.5 w-3.5" />
                  <span>Download Report</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Original Message (Plain Text) */}
          <Card>
            <CardHeader className="flex items-center gap-2">
              <MessageSquareText className="h-4 w-4 text-accent-blue-glow" />
              <div>
                <h2 className="text-base font-semibold text-white">
                  Original Message
                </h2>
                <p className="text-xs text-slate-400">
                  Submitted communication rendered strictly as plain inert text.
                </p>
              </div>
            </CardHeader>
            <CardContent>
              <pre className="whitespace-pre-wrap break-words rounded-xl border border-border-subtle bg-navy-950/80 p-4 font-mono text-sm leading-relaxed text-slate-100">
                {investigation.originalMessage || 'No message content recorded.'}
              </pre>
            </CardContent>
          </Card>

          {/* AI Investigation Insight & Safety Recommendations */}
          <AiExplanationSlot investigation={investigation} />

          {/* AI Investigation Assistant Chat */}
          <InvestigationChatPanel
            investigationId={investigation.investigationId || id}
            initialMessages={investigation.chatMessages}
          />

          {/* Extracted Digital Evidence */}
          <ExtractedEvidencePanel entities={investigation.extractedEntities} />

          {/* Detected Threat Indicators */}
          <DetectedIndicatorsPanel
            indicators={investigation.detectedIndicators}
            positiveSignals={investigation.positiveSignals}
          />

          {/* Historical Incident Correlation */}
          <Card>
            <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-accent-violet-glow" />
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Historical Incident Correlation
                  </h2>
                  <p className="text-xs text-slate-400">
                    Exact database matches on normalized identifiers from recorded incidents.
                  </p>
                </div>
              </div>
              <span className="self-start rounded-full border border-border-subtle bg-navy-950/70 px-3 py-1 font-mono text-xs text-slate-300 tabular-nums sm:self-auto">
                {historicalMatches.length} Match{historicalMatches.length === 1 ? '' : 'es'}
              </span>
            </CardHeader>
            <CardContent className="space-y-3">
              {historicalMatches.length === 0 ? (
                <p className="rounded-xl border border-border-subtle bg-navy-950/60 px-4 py-3 text-sm text-slate-400">
                  No historical matches found in the demonstration database.
                </p>
              ) : (
                historicalMatches.map((match, idx) => {
                  const matchedEntities = resolveMatchedEntities(match);
                  return (
                    <div
                      key={`${match.incidentId || 'match'}-${idx}`}
                      className="space-y-3 rounded-xl border border-border-subtle bg-navy-950/60 p-4"
                    >
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-accent-blue-glow">
                              {match.incidentId}
                            </span>
                            <span className="rounded-full border border-accent-violet/35 bg-accent-violet/10 px-2.5 py-0.5 font-mono text-[11px] text-accent-violet-glow">
                              {formatCategory(match.scamCategory)}
                            </span>
                            {match.isDemoData && (
                              <span className="rounded-full border border-risk-medium/40 bg-risk-medium/10 px-2.5 py-0.5 font-mono text-[11px] text-risk-medium-soft">
                                Demonstration Data
                              </span>
                            )}
                          </div>
                          <p className="text-sm font-semibold text-white">
                            {match.incidentTitle || match.incidentId}
                          </p>
                        </div>

                        <div className="flex items-center gap-2 self-start">
                          <span className="rounded-full border border-accent-violet/30 bg-accent-violet/10 px-2.5 py-0.5 font-mono text-xs text-accent-violet-glow tabular-nums">
                            {Math.round(Number(match.similarityScore) || 0)}% match
                          </span>
                          <Link to={`/incidents/${encodeURIComponent(match.incidentId)}`}>
                            <Button variant="secondary" size="sm">
                              <span>View Incident</span>
                              <ArrowRight className="h-3.5 w-3.5" />
                            </Button>
                          </Link>
                        </div>
                      </div>

                      {match.matchReason && (
                        <p className="text-xs leading-relaxed text-slate-300">
                          {match.matchReason}
                        </p>
                      )}

                      <div className="space-y-2">
                        {matchedEntities.map((entity, entityIdx) => {
                          const typeLabel =
                            ENTITY_TYPE_LABELS[entity.entityType] ||
                            entity.entityType ||
                            'Identifier';
                          const sharedCount = Number(entity.sharedIncidentCount) || 1;
                          return (
                            <div
                              key={`${entity.value}-${entityIdx}`}
                              className="rounded-lg border border-border-subtle bg-navy-900/80 px-3 py-2.5"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="rounded border border-border-subtle bg-navy-800 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-slate-300">
                                    {typeLabel}
                                  </span>
                                  <code className="break-all font-mono text-xs text-slate-100">
                                    {entity.value}
                                  </code>
                                </div>
                                <span className="font-mono text-[11px] text-accent-blue-glow tabular-nums">
                                  Shared by {sharedCount} incident{sharedCount === 1 ? '' : 's'}
                                </span>
                              </div>
                              {entity.reason && (
                                <p className="mt-1.5 text-xs text-slate-400">
                                  {entity.reason}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <DeleteInvestigationDialog
        isOpen={Boolean(showDeleteDialog && investigation)}
        investigationId={investigation?.investigationId || id}
        isDeleting={isDeleting}
        error={deleteError}
        onCancel={() => setShowDeleteDialog(false)}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
