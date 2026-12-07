import { SectionHeader } from '@/components/ui/SectionHeader';
import { EmptyState } from '@/components/common/EmptyState';

export function ModulePlaceholderPage({ title, description, icon, badge }) {
  return (
    <div className="space-y-6 animate-slide-up">
      <SectionHeader title={title} description={description} />
      <EmptyState
        icon={icon}
        badge={badge || 'Module Pending'}
        title={`${title} Workspace`}
        description="Architectural route and layout shell are configured. Feature logic will be implemented in upcoming modules."
      />
    </div>
  );
}
