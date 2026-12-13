import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { RiskBadge } from '@/components/ui/RiskBadge';

export function DetectedIndicatorsPanel({ indicators = [], positiveSignals = [] }) {
  const safeIndicators = Array.isArray(indicators) ? indicators : [];
  const safePositive = Array.isArray(positiveSignals) ? positiveSignals : [];

  return (
    <Card>
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">
            Detected Risk Indicators
          </h2>
          <p className="text-xs text-slate-400">
            Heuristic rules triggered, matched evidence phrases, and point contributions.
          </p>
        </div>
        <span className="self-start rounded-full border border-border-subtle bg-navy-950/70 px-3 py-1 font-mono text-xs text-slate-300 tabular-nums sm:self-auto">
          {safeIndicators.length} Indicator{safeIndicators.length === 1 ? '' : 's'}
        </span>
      </CardHeader>

      <CardContent className="space-y-4">
        {safeIndicators.length === 0 ? (
          <div className="rounded-xl border border-risk-low/25 bg-risk-low/5 p-4">
            <div className="flex items-start gap-3">
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-risk-low-soft" />
              <div className="space-y-2">
                <p className="text-sm font-medium text-white">
                  No threat indicators detected
                </p>
                <p className="text-xs text-slate-400">
                  No phishing links, credential theft requests, urgency threats, or payment scams were flagged by the deterministic heuristic engine.
                </p>
                {safePositive.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {safePositive.map((sig, idx) => (
                      <span
                        key={sig.code || idx}
                        className="rounded-full border border-risk-low/30 bg-risk-low/10 px-2.5 py-0.5 text-[11px] text-risk-low-soft"
                      >
                        {sig.label}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            {safeIndicators.map((indicator, idx) => {
              const name = indicator.indicatorName || indicator.label || indicator.code;
              const evidencePhrase =
                indicator.evidencePhrase ||
                indicator.evidence ||
                (Array.isArray(indicator.evidenceItems)
                  ? indicator.evidenceItems.join(', ')
                  : '');
              const points = Number(indicator.pointsAssigned ?? indicator.weight ?? 0);
              const severity = indicator.severityContribution || indicator.severity || 'LOW';
              const explanation = indicator.description || '';

              return (
                <div
                  key={`${indicator.code || 'ind'}-${idx}`}
                  className="rounded-xl border border-border-subtle bg-navy-950/60 p-4"
                >
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4 shrink-0 text-risk-medium-soft" />
                      <h3 className="text-sm font-semibold text-white">
                        {name}
                      </h3>
                    </div>
                    <div className="flex items-center gap-2">
                      <RiskBadge level={severity} />
                      <span className="rounded-full border border-accent-blue/30 bg-accent-blue/10 px-2.5 py-0.5 font-mono text-xs font-medium text-accent-blue-glow tabular-nums">
                        +{points} pts
                      </span>
                    </div>
                  </div>

                  {evidencePhrase && (
                    <div className="mt-3 rounded-lg border border-border-subtle bg-navy-900/80 px-3 py-2">
                      <span className="block font-mono text-[10px] uppercase tracking-wider text-slate-400">
                        Evidence Phrase (Inert Text)
                      </span>
                      <code className="mt-1 block break-all font-mono text-xs text-slate-200">
                        {evidencePhrase}
                      </code>
                    </div>
                  )}

                  {explanation && (
                    <p className="mt-2.5 text-xs leading-relaxed text-slate-400">
                      {explanation}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
