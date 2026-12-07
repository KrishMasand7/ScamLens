/**
 * Shared semantic design tokens for risk levels across badges, cards, charts, and graphs.
 */
export const RISK_LEVELS = {
  HIGH: {
    label: 'High Risk',
    color: '#EF4444',
    badgeClass: 'bg-risk-high/15 text-risk-high-soft border-risk-high/30',
    dotClass: 'bg-risk-high',
    glowClass: 'shadow-glow-high',
  },
  MEDIUM: {
    label: 'Medium Risk',
    color: '#F59E0B',
    badgeClass: 'bg-risk-medium/15 text-risk-medium-soft border-risk-medium/30',
    dotClass: 'bg-risk-medium',
    glowClass: '',
  },
  LOW: {
    label: 'Low Risk',
    color: '#10B981',
    badgeClass: 'bg-risk-low/15 text-risk-low-soft border-risk-low/30',
    dotClass: 'bg-risk-low',
    glowClass: '',
  },
};

export function getRiskMeta(level = 'LOW') {
  const normalized = String(level).toUpperCase();
  if (normalized === 'HIGH' || normalized === 'CRITICAL') return RISK_LEVELS.HIGH;
  if (normalized === 'MEDIUM' || normalized === 'MODERATE') return RISK_LEVELS.MEDIUM;
  return RISK_LEVELS.LOW;
}
