import { Handle, Position } from '@xyflow/react';
import { getNodeTypeConfig } from '@/constants/graphNodeConfig';
import { cn } from '@/utils/cn';

export function ThreatGraphNode({ data, selected }) {
  const config = getNodeTypeConfig(data.nodeType);
  const Icon = config.icon;
  const isCurrent = Boolean(data.metadata?.isCurrent);
  const isShared = Boolean(data.metadata?.isShared);
  const isHistorical = data.nodeType === 'historical_incident';
  const isSearchMatch = Boolean(data.isSearchMatch);

  return (
    <div
      className={cn(
        'w-[224px] rounded-xl border px-3 py-2.5 shadow-panel transition-all duration-150',
        config.borderClass,
        isCurrent && 'ring-2 ring-accent-blue/50 shadow-glow-blue',
        isSearchMatch && 'ring-2 ring-accent-violet-glow shadow-glow-violet',
        selected && 'ring-2 ring-white/80'
      )}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2 !w-2 !border-navy-950 !bg-slate-400"
      />

      <div className="flex items-start gap-2.5">
        <div
          className={cn(
            'mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border',
            config.iconClass
          )}
        >
          <Icon className="h-3.5 w-3.5" />
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-1.5">
            <span className="truncate font-mono text-[10px] uppercase tracking-wider text-slate-400">
              {config.label}
            </span>
            {isCurrent && (
              <span className="rounded bg-accent-blue/20 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-accent-blue-glow">
                Current
              </span>
            )}
            {isHistorical && data.metadata?.isDemoData && (
              <span className="rounded bg-risk-medium/15 px-1.5 py-0.5 font-mono text-[9px] uppercase text-risk-medium-soft">
                Demo
              </span>
            )}
            {!isCurrent && !isHistorical && isShared && (
              <span className="rounded bg-accent-violet/20 px-1.5 py-0.5 font-mono text-[9px] uppercase text-accent-violet-glow">
                Shared
              </span>
            )}
          </div>

          <p
            title={data.value}
            className="mt-1 truncate font-mono text-xs font-semibold text-white"
          >
            {data.label}
          </p>

          {data.nodeType === 'investigation' || data.nodeType === 'related_investigation' ? (
            <p className="mt-0.5 truncate text-[10px] text-slate-400">
              {data.metadata?.threatSeverity || 'LOW'} · {data.metadata?.threatScore ?? 0}/100
            </p>
          ) : isHistorical ? (
            <p className="mt-0.5 truncate text-[10px] text-slate-400">
              {data.metadata?.scamCategory || 'SCAM'} · {data.metadata?.severity || 'HIGH'}
            </p>
          ) : (
            <p className="mt-0.5 truncate text-[10px] text-slate-400">
              {data.metadata?.occurrenceCount > 1
                ? `Seen in ${data.metadata.occurrenceCount} records`
                : 'Single occurrence'}
            </p>
          )}
        </div>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !border-navy-950 !bg-slate-400"
      />
    </div>
  );
}
