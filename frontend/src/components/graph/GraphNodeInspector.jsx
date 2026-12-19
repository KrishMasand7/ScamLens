import { Link } from 'react-router-dom';
import { ArrowRight, Database, Lock, Network, X } from 'lucide-react';
import { Card, CardContent, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { RiskBadge } from '@/components/ui/RiskBadge';
import { getNodeTypeConfig } from '@/constants/graphNodeConfig';
import { cn } from '@/utils/cn';

export function GraphNodeInspector({ node, onClose, onSelectInvestigation }) {
  if (!node) return null;

  const config = getNodeTypeConfig(node.type);
  const Icon = config.icon;
  const meta = node.metadata || {};
  const isInvestigation =
    node.type === 'investigation' || node.type === 'related_investigation';
  const isIncident = node.type === 'historical_incident';
  const linkedInvestigations = Array.isArray(meta.linkedInvestigations)
    ? meta.linkedInvestigations
    : [];
  const linkedIncidents = Array.isArray(meta.linkedIncidents)
    ? meta.linkedIncidents
    : [];
  const extractedFrom = Array.isArray(meta.extractedFrom) ? meta.extractedFrom : [];

  return (
    <Card elevated className="h-full border-accent-blue/25">
      <CardHeader className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border',
              config.iconClass
            )}
          >
            <Icon className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <span
              className={cn(
                'inline-block rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase',
                config.badgeClass
              )}
            >
              {config.label}
            </span>
            <h2 className="mt-1 truncate font-mono text-sm font-semibold text-white">
              {node.label}
            </h2>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close node details"
          className="rounded-lg p-1 text-slate-400 hover:bg-navy-800 hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      </CardHeader>

      <CardContent className="space-y-4 text-xs">
        <div>
          <div className="flex items-center justify-between">
            <span className="font-medium uppercase tracking-wider text-slate-400">
              Value (Inert Text)
            </span>
            {meta.masked && (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-amber-300">
                <Lock className="h-3 w-3" />
                Masked
              </span>
            )}
          </div>
          <code className="mt-1.5 block break-all rounded-lg border border-border-subtle bg-navy-950/80 px-3 py-2 font-mono text-xs text-slate-100">
            {node.value || node.label}
          </code>
        </div>

        {isInvestigation && (
          <div className="space-y-3 rounded-xl border border-border-subtle bg-navy-950/60 p-3.5">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Severity</span>
              <RiskBadge level={meta.threatSeverity || 'LOW'} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Threat Score</span>
              <span className="font-mono font-semibold text-white tabular-nums">
                {meta.threatScore ?? 0} / 100
              </span>
            </div>
            {meta.communicationSource && (
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Source</span>
                <span className="font-mono text-slate-200">{meta.communicationSource}</span>
              </div>
            )}
            {meta.riskCategory && (
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Category</span>
                <span className="font-mono text-slate-200">{meta.riskCategory}</span>
              </div>
            )}
            <div className="flex flex-col gap-2 pt-1">
              <Link to={`/investigations/${encodeURIComponent(meta.investigationId || node.value)}`}>
                <Button variant="secondary" size="sm" className="w-full justify-between">
                  <span>View Full Investigation</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
              {onSelectInvestigation && !meta.isCurrent && (
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  className="w-full justify-between"
                  onClick={() => onSelectInvestigation(meta.investigationId || node.value)}
                >
                  <span>Focus Graph on Case</span>
                  <Network className="h-3.5 w-3.5" />
                </Button>
              )}
            </div>
          </div>
        )}

        {isIncident && (
          <div className="space-y-3 rounded-xl border border-risk-medium/30 bg-risk-medium/5 p-3.5">
            {meta.incidentTitle && (
              <p className="text-sm font-semibold text-white">{meta.incidentTitle}</p>
            )}
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Severity</span>
              <RiskBadge level={meta.severity || 'HIGH'} />
            </div>
            {meta.scamCategory && (
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Category</span>
                <span className="font-mono text-slate-200">{meta.scamCategory}</span>
              </div>
            )}
            {meta.isDemoData && (
              <div className="flex items-start gap-2 rounded-lg border border-risk-medium/35 bg-risk-medium/10 px-2.5 py-2 text-[11px] text-risk-medium-soft">
                <Database className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  {meta.demoLabel || 'Demonstration Data — Fictional Scam Incident'}
                </span>
              </div>
            )}
            <Link to={`/incidents/${encodeURIComponent(meta.incidentId || node.value)}`}>
              <Button variant="secondary" size="sm" className="w-full justify-between">
                <span>View Incident</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </Link>
          </div>
        )}

        {!isInvestigation && !isIncident && (
          <>
            {extractedFrom.length > 0 && (
              <div>
                <p className="font-medium uppercase tracking-wider text-slate-400">
                  Extracted From
                </p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {extractedFrom.map((invId) => (
                    <Link
                      key={`ext-${invId}`}
                      to={`/investigations/${encodeURIComponent(invId)}`}
                      className="rounded border border-border-subtle bg-navy-950/70 px-2 py-1 font-mono text-[11px] text-accent-blue-glow hover:border-accent-blue/50"
                    >
                      {invId}
                    </Link>
                  ))}
                </div>
              </div>
            )}

            <div>
              <p className="font-medium uppercase tracking-wider text-slate-400">
                Linked Investigations ({linkedInvestigations.length})
              </p>
              {linkedInvestigations.length === 0 ? (
                <p className="mt-1 text-slate-500">None linked.</p>
              ) : (
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {linkedInvestigations.map((invId) => (
                    <Link
                      key={`inv-${invId}`}
                      to={`/investigations/${encodeURIComponent(invId)}`}
                      className="rounded border border-accent-blue/30 bg-accent-blue/10 px-2 py-1 font-mono text-[11px] text-accent-blue-glow hover:bg-accent-blue/20"
                    >
                      {invId}
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div>
              <p className="font-medium uppercase tracking-wider text-slate-400">
                Linked Historical Incidents ({linkedIncidents.length})
              </p>
              {linkedIncidents.length === 0 ? (
                <p className="mt-1 text-slate-500">No historical incident matches.</p>
              ) : (
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {linkedIncidents.map((incId) => (
                    <Link
                      key={`inc-${incId}`}
                      to={`/incidents/${encodeURIComponent(incId)}`}
                      className="rounded border border-risk-medium/35 bg-risk-medium/10 px-2 py-1 font-mono text-[11px] text-risk-medium-soft hover:bg-risk-medium/20"
                    >
                      {incId}
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
