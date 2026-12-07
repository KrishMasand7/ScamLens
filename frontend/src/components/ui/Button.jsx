import { cn } from '@/utils/cn';

const VARIANTS = {
  primary:
    'bg-gradient-to-r from-accent-blue to-accent-violet text-white shadow-glow-blue hover:brightness-110 border border-white/10',
  secondary:
    'bg-navy-800 hover:bg-navy-700 text-slate-200 border border-border-default',
  ghost:
    'bg-transparent hover:bg-navy-800/70 text-slate-300 hover:text-white border border-transparent',
  danger:
    'bg-risk-high/15 hover:bg-risk-high/25 text-risk-high-soft border border-risk-high/30',
};

const SIZES = {
  sm: 'h-8 px-3 text-xs rounded-lg gap-1.5',
  md: 'h-9 px-4 text-sm rounded-lg gap-2',
  lg: 'h-11 px-5 text-sm rounded-xl gap-2',
};

export function Button({
  children,
  variant = 'primary',
  size = 'md',
  className,
  ...props
}) {
  return (
    <button
      className={cn(
        'inline-flex items-center justify-center font-medium transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-accent-blue/50 disabled:opacity-50 disabled:pointer-events-none',
        VARIANTS[variant],
        SIZES[size],
        className
      )}
      {...props}
    >
      {children}
    </button>
  );
}
