import { Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { getRiskMeta } from '@/utils/riskStyles';
import { cn } from '@/utils/cn';

const METER_FILL_CLASSES = {
  CRITICAL: 'bg-gradient-to-r from-risk-high to-red-600 shadow-glow-high',
  HIGH: 'bg-gradient-to-r from-risk-medium to-risk-high shadow-glow-high',
  MEDIUM: 'bg-gradient-to-r from-accent-blue to-risk-medium',
  LOW: 'bg-gradient-to-r from-risk-low to-emerald-400',
};

export function ThreatScorePanel({ investigation, sourceLabel }) {
  const score = Math.max(0, Math.min(100, Number(investigation?.threatScore) || 0));
  const severity = String(investigation?.threatSeverity || 'LOW').toUpperCase();
  const riskMeta = getRiskMeta(severity);
  const meterFill = METER_FILL_CLASSES[severity] || METER_FILL_CLASSES.LOW;
  const isLow = severity === 'LOW';

  return (
    <Card elevated>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <div
            className={cn(
              'flex h-9 w-9 items-center justify-center rounded-lg border',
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
            <h2 className="text-base font-semibold text-white">
              Threat Assessment
            </h2>
            <p className="font-mono text-xs text-slate-400">
              {investigation?.investigationId || 'INV-PENDING'}
              {sourceLabel ? ` • Source: ${sourceLabel}` : ''}
              {investigation?.riskCategory
                ? ` • Category: ${investigation.riskCategory}`
                : ''}
            </p>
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
                className="text-4xl font-bold tracking-tight text-white tabular-nums"
                style={{ color: riskMeta.color }}
              >
                {score}
              </span>
              <span className="font-mono text-sm text-slate-400">/ 100</span>
            </div>
          </div>

          <div className="flex items-center gap-4 font-mono text-[11px] text-slate-400">
            <span>0–24 Low</span>
            <span>25–49 Medium</span>
            <span>50–74 High</span>
            <span>75–100 Critical</span>
          </div>
        </div>

        {/* Visual Threat Meter */}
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

        {investigation?.investigationSummary && (
          <p className="rounded-lg border border-border-subtle bg-navy-950/60 px-3.5 py-2.5 text-sm leading-relaxed text-slate-300">
            {investigation.investigationSummary}
          </p>
        )}

        {/* Required Heuristic Disclaimer */}
        <div className="flex items-center gap-2 rounded-lg border border-border-subtle bg-navy-950/50 px-3 py-2 text-xs text-slate-400">
          <Info className="h-3.5 w-3.5 shrink-0 text-accent-blue-glow" />
          <span>Heuristic score, not a validated fraud probability.</span>
        </div>
      </CardContent>
    </Card>
  );
}
