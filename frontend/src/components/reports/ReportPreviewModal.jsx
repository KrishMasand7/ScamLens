import { FileDown, Info, ShieldAlert, X } from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import {
  formatProviderLabel,
  formatReportDate,
  maskIdentifierByGuess,
  maskSensitiveEntityValue,
} from '@/utils/pdfReportGenerator';
import { getRiskMeta } from '@/utils/riskStyles';

export function ReportPreviewModal({ investigation, onClose, onDownload }) {
  if (!investigation) return null;

  const invId = investigation.investigationId || investigation._id || 'UNKNOWN';
  const score = Math.max(0, Math.min(100, Number(investigation.threatScore) || 0));
  const severity = String(investigation.threatSeverity || 'LOW').toUpperCase();
  const riskMeta = getRiskMeta(severity);
  const entities = Array.isArray(investigation.extractedEntities)
    ? investigation.extractedEntities
    : [];
  const indicators = Array.isArray(investigation.detectedIndicators)
    ? investigation.detectedIndicators
    : [];
  const matches = Array.isArray(investigation.historicalMatches)
    ? investigation.historicalMatches
    : [];
  const recommendations = Array.isArray(investigation.recommendations)
    ? investigation.recommendations.filter(Boolean)
    : [];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-preview-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
    >
      <Card elevated className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden border-accent-blue/35">
        <CardHeader className="flex flex-wrap items-center justify-between gap-3 bg-navy-900">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-accent-blue to-accent-violet text-white">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h2 id="report-preview-title" className="text-base font-semibold text-white">
                ScamLens AI — Forensic Report Preview
              </h2>
              <p className="font-mono text-xs text-slate-400">
                {invId} · {formatReportDate(investigation.createdAt)} ·{' '}
                {investigation.communicationSource || 'OTHER'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => onDownload(investigation)}
            >
              <FileDown className="h-3.5 w-3.5" />
              <span>Download PDF</span>
            </Button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close report preview"
              className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </CardHeader>

        <CardContent className="flex-1 space-y-5 overflow-y-auto bg-navy-950/75 p-5 text-sm">
          {/* Score & Metadata Summary */}
          <div className="flex flex-col gap-4 rounded-xl border border-border-subtle bg-navy-900/90 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1 text-xs text-slate-400">
              <p>
                <span className="uppercase tracking-wider">Category:</span>{' '}
                <span className="font-mono text-slate-200">
                  {investigation.riskCategory || 'BENIGN'}
                </span>
              </p>
              <p>
                <span className="uppercase tracking-wider">Engine:</span>{' '}
                <span className="text-slate-200">
                  {formatProviderLabel(investigation.aiMetadata)}
                </span>
              </p>
            </div>
            <div className="flex items-center gap-4">
              <div className="text-right">
                <span className="block text-[11px] uppercase tracking-wider text-slate-400">
                  Threat Score
                </span>
                <span
                  className="font-mono text-2xl font-bold tabular-nums"
                  style={{ color: riskMeta.color }}
                >
                  {score}
                  <span className="text-xs font-normal text-slate-400"> / 100</span>
                </span>
              </div>
              <RiskBadge level={severity} />
            </div>
          </div>

          {/* Original Message */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Original Message (Plain Inert Text)
            </h3>
            <pre className="whitespace-pre-wrap break-words rounded-xl border border-border-subtle bg-navy-900/80 p-3.5 font-mono text-xs leading-relaxed text-slate-100">
              {investigation.originalMessage || 'No message content recorded.'}
            </pre>
          </section>

          {/* Summary */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Investigation Summary
            </h3>
            <p className="rounded-xl border border-border-subtle bg-navy-900/80 p-3.5 text-xs leading-relaxed text-slate-200">
              {investigation.investigationSummary ||
                investigation.explanation ||
                'No summary available.'}
            </p>
          </section>

          {/* Extracted Identifiers (Masked) */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Extracted Identifiers ({entities.length}) — Sensitive Values Masked
            </h3>
            {entities.length === 0 ? (
              <p className="rounded-xl border border-border-subtle bg-navy-900/60 p-3 text-xs text-slate-400">
                No extracted identifiers were detected in this communication.
              </p>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-border-subtle bg-navy-900/80">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-subtle bg-navy-950/70 text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="px-3 py-2">Type</th>
                      <th className="px-3 py-2">Value (Masked / Inert)</th>
                      <th className="px-3 py-2 text-right">Confidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {entities.map((ent, idx) => (
                      <tr key={`${ent.entityType}-${idx}`}>
                        <td className="px-3 py-2 font-mono text-slate-300">
                          {ent.entityType}
                        </td>
                        <td className="px-3 py-2 break-all font-mono text-slate-100">
                          {maskSensitiveEntityValue(
                            ent.entityType,
                            ent.normalizedValue || ent.originalValue
                          )}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-accent-blue-glow tabular-nums">
                          {Math.round(Number(ent.confidence) || 0)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Detected Indicators */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Detected Threat Indicators ({indicators.length})
            </h3>
            {indicators.length === 0 ? (
              <p className="rounded-xl border border-border-subtle bg-navy-900/60 p-3 text-xs text-slate-400">
                No threat indicators were triggered by the deterministic rule engine.
              </p>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-border-subtle bg-navy-900/80">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-subtle bg-navy-950/70 text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="px-3 py-2">Indicator</th>
                      <th className="px-3 py-2">Severity</th>
                      <th className="px-3 py-2 text-right">Points</th>
                      <th className="px-3 py-2">Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {indicators.map((ind, idx) => (
                      <tr key={`${ind.code || 'ind'}-${idx}`}>
                        <td className="px-3 py-2 font-medium text-white">
                          {ind.indicatorName || ind.label || ind.code}
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-300">
                          {ind.severityContribution || ind.severity || 'LOW'}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-accent-blue-glow tabular-nums">
                          +{Number(ind.pointsAssigned ?? ind.weight ?? 0)}
                        </td>
                        <td className="px-3 py-2 break-all font-mono text-slate-300">
                          {ind.evidencePhrase || ind.evidence || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Historical Matches */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Historical Matches ({matches.length})
            </h3>
            {matches.length === 0 ? (
              <p className="rounded-xl border border-border-subtle bg-navy-900/60 p-3 text-xs text-slate-400">
                No historical incident matches found in the demonstration database.
              </p>
            ) : (
              <div className="space-y-2">
                {matches.some((m) => m.isDemoData) && (
                  <p className="rounded-lg border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-risk-medium-soft">
                    Demonstration Data Disclaimer: Matched incidents marked as Demonstration Data are fictional scam scenarios seeded for correlation testing.
                  </p>
                )}
                {matches.map((m, idx) => (
                  <div
                    key={`${m.incidentId}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border-subtle bg-navy-900/80 px-3.5 py-2.5 text-xs"
                  >
                    <div>
                      <p className="font-semibold text-white">
                        {m.incidentId} — {m.incidentTitle}
                      </p>
                      <p className="font-mono text-slate-400">
                        {m.scamCategory} · Matched:{' '}
                        {(m.matchedIdentifiers || [])
                          .map((val) => maskIdentifierByGuess(val))
                          .join(', ') || '—'}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {m.isDemoData && (
                        <span className="rounded-full border border-risk-medium/40 bg-risk-medium/10 px-2 py-0.5 font-mono text-[10px] text-risk-medium-soft">
                          Demonstration Data
                        </span>
                      )}
                      <span className="font-mono text-accent-violet-glow tabular-nums">
                        {Math.round(Number(m.similarityScore) || 0)}%
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Recommendations */}
          {recommendations.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Safety Recommendations
              </h3>
              <ul className="space-y-1.5 rounded-xl border border-border-subtle bg-navy-900/80 p-3.5 text-xs text-slate-200">
                {recommendations.map((rec, idx) => (
                  <li key={`${rec}-${idx}`}>
                    {idx + 1}. {rec}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* Required Disclaimer */}
          <div className="flex items-center gap-2 rounded-xl border border-border-subtle bg-navy-900/90 px-3.5 py-2.5 text-xs text-slate-400">
            <Info className="h-4 w-4 shrink-0 text-accent-blue-glow" />
            <span>Heuristic score, not a validated fraud probability.</span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
