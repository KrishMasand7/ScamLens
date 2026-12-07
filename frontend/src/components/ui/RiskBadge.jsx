import { cn } from '@/utils/cn';
import { getRiskMeta } from '@/utils/riskStyles';

export function RiskBadge({ level = 'LOW', label, className }) {
  const meta = getRiskMeta(level);
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border font-mono tracking-tight',
        meta.badgeClass,
        className
      )}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full', meta.dotClass)} />
      {label || meta.label}
    </span>
  );
}
