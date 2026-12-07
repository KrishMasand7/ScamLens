import { Card, CardContent } from '@/components/ui/Card';

export function EmptyState({ icon: Icon, title, description, badge }) {
  return (
    <Card className="border-dashed">
      <CardContent className="flex flex-col items-center justify-center py-14 text-center">
        {Icon && (
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-accent-blue/25 bg-accent-blue/10 text-accent-blue-glow">
            <Icon className="h-6 w-6" />
          </div>
        )}
        {badge && (
          <span className="mb-2 rounded-full border border-accent-violet/30 bg-accent-violet/10 px-2.5 py-0.5 font-mono text-[11px] text-accent-violet-glow">
            {badge}
          </span>
        )}
        <h2 className="text-base font-semibold text-white">{title}</h2>
        <p className="mt-1.5 max-w-md text-sm text-slate-400">{description}</p>
      </CardContent>
    </Card>
  );
}
