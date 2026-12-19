import mongoose from "mongoose";
import { Investigation } from "../models/Investigation.js";
import { ExtractedEntity } from "../models/ExtractedEntity.js";
import { getDatabaseStatus } from "../config/db.js";
import { ApiError } from "../utils/ApiError.js";
import { generatePrefixedId } from "../utils/idGenerator.js";
import { extractDigitalEvidence } from "./evidenceExtractionService.js";
import { syncExtractedEntities } from "./entityExtractorService.js";
import { scoreThreatEvidence } from "./threatScoringService.js";
import { enrichAnalysisWithAi } from "./aiEnrichmentService.js";
import { recordAuditLog } from "./auditLogService.js";

function assertDatabaseConnected() {
  if (getDatabaseStatus() !== "connected") {
    throw new ApiError(
      503,
      "Database is currently unavailable. Please verify MongoDB connectivity.",
    );
  }
}

function buildIdLookupQuery(id) {
  if (mongoose.Types.ObjectId.isValid(id)) {
    return { $or: [{ _id: id }, { investigationId: id }] };
  }
  return { investigationId: id };
}

export async function createAndAnalyzeInvestigation({
  originalMessage,
  communicationSource,
  req,
}) {
  assertDatabaseConnected();

  const {
    extractedEntities,
    groupedIdentifiers: identifiers,
    sanitizedMessage,
  } = extractDigitalEvidence(originalMessage);

  const baseAnalysis = await scoreThreatEvidence({
    originalMessage,
    communicationSource,
    extractedEntities,
    groupedIdentifiers: identifiers,
  });

  const analysis = await enrichAnalysisWithAi({
    originalMessage: sanitizedMessage || originalMessage,
    communicationSource,
    analysis: baseAnalysis,
  });

  const investigation = await Investigation.create({
    investigationId: generatePrefixedId("INV"),
    originalMessage: sanitizedMessage || originalMessage,
    communicationSource,
    extractedIdentifiers: identifiers,
    extractedEntities,
    threatScore: analysis.threatScore,
    threatSeverity: analysis.threatSeverity,
    riskCategory: analysis.riskCategory,
    riskFactors: analysis.riskFactors,
    detectedIndicators: analysis.detectedIndicators,
    positiveSignals: analysis.positiveSignals,
    negativeSignals: analysis.negativeSignals,
    historicalMatches: analysis.historicalMatches,
    recommendations: analysis.recommendations,
    explanation: analysis.explanation,
    investigationSummary: analysis.investigationSummary,
    scoringExplanation: analysis.scoringExplanation,
    aiMetadata: analysis.aiMetadata,
  });

  const entityRefs = await syncExtractedEntities({
    extractedEntities,
    riskScore: analysis.threatScore,
    riskSeverity: analysis.threatSeverity,
    investigationObjectId: investigation._id,
    isDemoData: false,
  });

  if (entityRefs.length > 0) {
    investigation.extractedEntityRefs = entityRefs;
    await investigation.save();
  }

  await recordAuditLog({
    action: "ANALYZE_EVIDENCE",
    resourceType: "INVESTIGATION",
    resourceId: investigation.investigationId,
    req,
    details: {
      communicationSource,
      threatScore: investigation.threatScore,
      threatSeverity: investigation.threatSeverity,
      extractedEntityCount: entityRefs.length,
    },
  });

  return investigation;
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function listInvestigations({
  page = 1,
  limit = 20,
  severity,
  source,
  search,
  sortBy = "date",
  sortOrder = "desc",
}) {
  assertDatabaseConnected();

  const filter = {};
  if (severity) filter.threatSeverity = severity;
  if (source) filter.communicationSource = source;
  if (search) {
    const safeSearch = escapeRegex(search);
    filter.$or = [
      { investigationId: { $regex: safeSearch, $options: "i" } },
      { originalMessage: { $regex: safeSearch, $options: "i" } },
      { investigationSummary: { $regex: safeSearch, $options: "i" } },
    ];
  }

  const sortDirection = sortOrder === "asc" ? 1 : -1;
  const sortSpec =
    sortBy === "score"
      ? { threatScore: sortDirection, createdAt: -1 }
      : { createdAt: sortDirection };

  const skip = (page - 1) * limit;
  const [items, total] = await Promise.all([
    Investigation.find(filter)
      .sort(sortSpec)
      .skip(skip)
      .limit(limit)
      .lean(),
    Investigation.countDocuments(filter),
  ]);

  return {
    items,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit) || 1,
    },
  };
}

export async function getInvestigationById(id) {
  assertDatabaseConnected();

  const investigation = await Investigation.findOne(buildIdLookupQuery(id))
    .populate(
      "extractedEntityRefs",
      "entityId type displayValue riskScore riskSeverity occurrenceCount",
    )
    .lean();

  if (!investigation) {
    throw new ApiError(404, `Investigation not found: ${id}`);
  }

  return investigation;
}

export async function deleteInvestigationById(id, req) {
  assertDatabaseConnected();

  const deleted = await Investigation.findOneAndDelete(buildIdLookupQuery(id));
  if (!deleted) {
    throw new ApiError(404, `Investigation not found: ${id}`);
  }

  await ExtractedEntity.updateMany(
    { linkedInvestigations: deleted._id },
    { $pull: { linkedInvestigations: deleted._id } },
  );

  await recordAuditLog({
    action: "DELETE_INVESTIGATION",
    resourceType: "INVESTIGATION",
    resourceId: deleted.investigationId,
    req,
    details: { deletedObjectId: deleted._id.toString() },
  });

  return deleted;
}
