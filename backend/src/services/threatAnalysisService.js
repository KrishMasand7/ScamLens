import { getGeminiClient } from './geminiService.js';
import { env } from '../config/env.js';
import { extractDigitalEvidence } from './evidenceExtractionService.js';
import {
  mapScoreToSeverity,
  matchHistoricalIncidents,
  scoreThreatEvidence,
  SEVERITY_THRESHOLDS,
} from './threatScoringService.js';

export { SEVERITY_THRESHOLDS };

export function scoreToSeverity(score) {
  return mapScoreToSeverity(score);
}

/**
 * Delegates historical incident matching to the canonical database-backed matcher.
 */
export async function findHistoricalMatches(_text, identifiers) {
  return matchHistoricalIncidents(identifiers);
}

/**
 * Generates an optional narrative summary using Gemini when configured,
 * without altering the deterministic score, severity, or indicators.
 */
async function enrichNarrativeWithGemini({
  communicationSource,
  analysis,
}) {
  const gemini = getGeminiClient();
  if (!gemini) {
    return null;
  }

  try {
    const prompt = `Summarize this scam investigation assessment concisely in 2-3 sentences for a cybersecurity analyst:\nSource: ${communicationSource}\nThreat Score: ${analysis.threatScore}/100 (${analysis.threatSeverity})\nRisk Category: ${analysis.riskCategory}\nIndicators: ${analysis.detectedIndicators.map((i) => i.label).join(', ') || 'None'}\nHistorical Matches: ${analysis.historicalMatches.map((m) => m.incidentTitle).join(', ') || 'None'}`;
    const response = await gemini.models.generateContent({
      model: env.geminiModel,
      contents: prompt,
    });
    const text = response?.text?.trim();
    if (text) {
      return {
        summary: text,
        aiMetadata: {
          provider: 'gemini',
          model: env.geminiModel,
          enriched: true,
        },
      };
    }
  } catch {
    // Gracefully fall back to deterministic summary if external AI call fails
  }

  return null;
}

/**
 * Compatibility facade delegating scoring, indicator evaluation, and historical matching
 * to the single canonical threatScoringService engine.
 */
export async function analyzeEvidence({
  originalMessage,
  communicationSource = 'OTHER',
  identifiers = null,
  extractedEntities = null,
}) {
  let resolvedEntities = extractedEntities;
  let resolvedIdentifiers = identifiers;

  if (!resolvedEntities || !resolvedIdentifiers) {
    const extracted = extractDigitalEvidence(originalMessage);
    resolvedEntities = resolvedEntities || extracted.extractedEntities;
    resolvedIdentifiers = resolvedIdentifiers || extracted.groupedIdentifiers;
  }

  const analysis = await scoreThreatEvidence({
    originalMessage,
    communicationSource,
    extractedEntities: resolvedEntities,
    groupedIdentifiers: resolvedIdentifiers,
  });

  const enriched = await enrichNarrativeWithGemini({
    communicationSource,
    analysis,
  });

  if (enriched) {
    return {
      ...analysis,
      investigationSummary: enriched.summary,
      aiMetadata: enriched.aiMetadata,
    };
  }

  return analysis;
}
