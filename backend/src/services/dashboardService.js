import { Investigation } from '../models/Investigation.js';
import { ScamIncident } from '../models/ScamIncident.js';
import { ExtractedEntity } from '../models/ExtractedEntity.js';
import { AuditLog } from '../models/AuditLog.js';
import { getDatabaseStatus } from '../config/db.js';
import { ApiError } from '../utils/ApiError.js';

export async function getDashboardStats() {
  if (getDatabaseStatus() !== 'connected') {
    throw new ApiError(
      503,
      'Database is currently unavailable. Please verify MongoDB connectivity.'
    );
  }

  const [
    totalInvestigations,
    totalIncidents,
    demoIncidentsCount,
    totalExtractedEntities,
    totalAuditLogs,
    severityAgg,
    sourceAgg,
    categoryAgg,
    scoreAgg,
    recentInvestigations,
    highestRiskRecentInvestigations,
    topEntities,
  ] = await Promise.all([
    Investigation.countDocuments(),
    ScamIncident.countDocuments(),
    ScamIncident.countDocuments({ isDemoData: true }),
    ExtractedEntity.countDocuments(),
    AuditLog.countDocuments(),
    Investigation.aggregate([
      { $group: { _id: '$threatSeverity', count: { $sum: 1 } } },
    ]),
    Investigation.aggregate([
      { $group: { _id: '$communicationSource', count: { $sum: 1 } } },
    ]),
    ScamIncident.aggregate([
      { $group: { _id: '$scamCategory', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
    ]),
    Investigation.aggregate([
      {
        $group: {
          _id: null,
          avgScore: { $avg: '$threatScore' },
          maxScore: { $max: '$threatScore' },
        },
      },
    ]),
    Investigation.find()
      .select(
        'investigationId communicationSource threatScore threatSeverity riskCategory originalMessage createdAt'
      )
      .sort({ createdAt: -1 })
      .limit(6)
      .lean(),
    Investigation.find({ threatSeverity: { $in: ['HIGH', 'CRITICAL'] } })
      .select(
        'investigationId communicationSource threatScore threatSeverity riskCategory createdAt'
      )
      .sort({ threatScore: -1, createdAt: -1 })
      .limit(5)
      .lean(),
    ExtractedEntity.find()
      .select('entityId type displayValue riskScore riskSeverity occurrenceCount isDemoData')
      .sort({ occurrenceCount: -1, riskScore: -1 })
      .limit(8)
      .lean(),
  ]);

  const severityBreakdown = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const row of severityAgg) {
    if (row._id in severityBreakdown) {
      severityBreakdown[row._id] = row.count;
    }
  }

  const sourceBreakdown = sourceAgg.map((row) => ({
    source: row._id,
    count: row.count,
  }));

  const incidentCategories = categoryAgg.map((row) => ({
    category: row._id,
    count: row.count,
  }));

  const avgThreatScore = scoreAgg[0]?.avgScore
    ? Number(scoreAgg[0].avgScore.toFixed(1))
    : 0;

  return {
    totals: {
      investigations: totalInvestigations,
      incidents: totalIncidents,
      demoIncidents: demoIncidentsCount,
      extractedEntities: totalExtractedEntities,
      auditLogs: totalAuditLogs,
    },
    threatMetrics: {
      averageThreatScore: avgThreatScore,
      highestThreatScore: scoreAgg[0]?.maxScore ?? 0,
      severityBreakdown,
    },
    distributions: {
      bySource: sourceBreakdown,
      byIncidentCategory: incidentCategories,
    },
    recentInvestigations,
    highestRiskRecentInvestigations,
    topEntities,
  };
}
