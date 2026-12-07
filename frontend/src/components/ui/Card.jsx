import { cn } from '@/utils/cn';

export function Card({ children, className, elevated = false }) {
  return (
    <div
      className={cn(
        elevated ? 'soc-surface-elevated' : 'soc-surface',
        'transition-colors duration-200',
        className
      )}
    >
      {children}
    </div>
  );
}

export function CardHeader({ children, className }) {
  return (
    <div className={cn('px-5 py-4 border-b border-border-subtle', className)}>
      {children}
    </div>
  );
}

export function CardContent({ children, className }) {
  return <div className={cn('p-5', className)}>{children}</div>;
}
