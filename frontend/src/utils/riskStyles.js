/**
 * Shared semantic design tokens and canonical severity thresholds across badges, cards, charts, and graphs.
 * Thresholds match backend threatScoringService:
 *   LOW: 0-24, MEDIUM: 25-49, HIGH: 50-74, CRITICAL: 75-100
 */
export const SEVERITY_THRESHOLDS = {
  LOW: { min: 0, max: 24 },
  MEDIUM: { min: 25, max: 49 },
  HIGH: { min: 50, max: 74 },
  CRITICAL: { min: 75, max: 100 },
};

export const RISK_LEVELS = {
  CRITICAL: {
    label: 'Critical Risk',
    color: '#DC2626',
    badgeClass: 'bg-red-600/20 text-red-300 border-red-500/40',
    dotClass: 'bg-red-500',
    glowClass: 'shadow-glow-high',
  },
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

export function scoreToSeverity(score = 0) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  if (clamped >= SEVERITY_THRESHOLDS.CRITICAL.min) return 'CRITICAL';
  if (clamped >= SEVERITY_THRESHOLDS.HIGH.min) return 'HIGH';
  if (clamped >= SEVERITY_THRESHOLDS.MEDIUM.min) return 'MEDIUM';
  return 'LOW';
}

export function getRiskMeta(level = 'LOW') {
  const normalized = String(level).toUpperCase();
  if (normalized === 'CRITICAL') return RISK_LEVELS.CRITICAL;
  if (normalized === 'HIGH') return RISK_LEVELS.HIGH;
  if (normalized === 'MEDIUM' || normalized === 'MODERATE') return RISK_LEVELS.MEDIUM;
  return RISK_LEVELS.LOW;
}
