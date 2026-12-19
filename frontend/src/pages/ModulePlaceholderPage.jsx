import { SectionHeader } from '@/components/ui/SectionHeader';
import { EmptyState } from '@/components/common/EmptyState';

export function ModulePlaceholderPage({
  title,
  description,
  workspaceDescription,
  icon,
  badge,
}) {
  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader title={title} description={description} />
      <EmptyState
        icon={icon}
        badge={badge || 'Coming Soon'}
        title={`${title} Workspace`}
        description={
          workspaceDescription ||
          'This workspace is coming soon with dedicated scam investigation tools.'
        }
      />
    </div>
  );
}
