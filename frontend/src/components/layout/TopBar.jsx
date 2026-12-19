import { Menu, Activity } from 'lucide-react';
import { useHealthCheck } from '@/hooks/useHealthCheck';
import { cn } from '@/utils/cn';

export function TopBar({ onOpenMenu }) {
  const { status, meta } = useHealthCheck();

  const statusConfig = {
    online: {
      label: 'AI Engine Online',
      dot: 'bg-risk-low',
      pill: 'border-risk-low/30 bg-risk-low/10 text-risk-low-soft',
    },
    offline: {
      label: 'AI Engine Offline',
      dot: 'bg-risk-high',
      pill: 'border-risk-high/30 bg-risk-high/10 text-risk-high-soft',
    },
    checking: {
      label: 'Connecting...',
      dot: 'bg-risk-medium animate-pulse',
      pill: 'border-risk-medium/30 bg-risk-medium/10 text-risk-medium-soft',
    },
  }[status];

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-border-subtle bg-navy-950/80 px-4 backdrop-blur-md sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMenu}
          className="rounded-lg border border-border-subtle bg-navy-900 p-2 text-slate-300 hover:bg-navy-800 hover:text-white lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400">
          <span className="font-mono text-slate-500">ENV:</span>
          <span className="rounded bg-navy-800 px-2 py-0.5 font-mono text-slate-300 border border-border-subtle">
            {import.meta.env.VITE_APP_ENV || 'development'}
          </span>
        </div>
      </div>

      <div className="flex items-center gap-3">
        {meta?.database && (
          <span className="hidden md:inline-flex items-center gap-1.5 rounded-full border border-border-subtle bg-navy-900 px-3 py-1 font-mono text-xs text-slate-300">
            DB: {meta.database}
          </span>
        )}
        <div
          className={cn(
            'inline-flex items-center gap-2 rounded-full border px-3 py-1 font-mono text-xs',
            statusConfig.pill
          )}
        >
          <Activity className="h-3.5 w-3.5" />
          <span className={cn('h-1.5 w-1.5 rounded-full', statusConfig.dot)} />
          <span>{statusConfig.label}</span>
        </div>
      </div>
    </header>
  );
}
