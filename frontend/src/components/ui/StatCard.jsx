import { Card } from './Card';
import { cn } from '@/utils/cn';

export function StatCard({ title, value, subtitle, icon: Icon, accent = 'blue' }) {
  const accentMap = {
    blue: 'text-accent-blue-glow bg-accent-blue/10 border-accent-blue/25',
    violet: 'text-accent-violet-glow bg-accent-violet/10 border-accent-violet/25',
    high: 'text-risk-high-soft bg-risk-high/10 border-risk-high/25',
    medium: 'text-risk-medium-soft bg-risk-medium/10 border-risk-medium/25',
    low: 'text-risk-low-soft bg-risk-low/10 border-risk-low/25',
  };

  return (
    <Card className="p-5 hover:border-border-default">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            {title}
          </p>
          <p className="mt-2 text-2xl font-semibold tracking-tight text-white tabular-nums">
            {value}
          </p>
          {subtitle && (
            <p className="mt-1 text-xs text-slate-400">{subtitle}</p>
          )}
        </div>
        {Icon && (
          <div
            className={cn(
              'flex h-10 w-10 items-center justify-center rounded-lg border',
              accentMap[accent] || accentMap.blue
            )}
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </Card>
  );
}
