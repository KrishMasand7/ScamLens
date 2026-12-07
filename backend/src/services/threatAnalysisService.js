import { ScamIncident } from '../models/ScamIncident.js';
import { getGeminiClient } from './geminiService.js';
import { env } from '../config/env.js';

const HEURISTIC_RULES = [
  {
    code: 'URGENCY_COERCION',
    label: 'Artificial Urgency or Account Suspension Threat',
    category: 'SOCIAL_ENGINEERING',
    severity: 'HIGH',
    weight: 22,
    pattern:
      /\b(urgent|immediately|within 24 hours|suspended|locked|deactivated|final notice|verify now|act fast|unauthorized login)\b/i,
  },
  {
    code: 'CREDENTIAL_HARVEST_LURE',
    label: 'Credential, OTP, or PIN Verification Request',
    category: 'PHISHING',
    severity: 'CRITICAL',
    weight: 28,
    pattern:
      /\b(verify your account|confirm your password|otp|one-time password|pin|ssn|seed phrase|recovery phrase|kyc update)\b/i,
  },
  {
    code: 'FINANCIAL_PAYMENT_DEMAND',
    label: 'Upfront Fee, Wire, Gift Card, or Crypto Transfer Request',
    category: 'FINANCIAL_FRAUD',
    severity: 'HIGH',
    weight: 25,
    pattern:
      /\b(gift card|wire transfer|send btc|send usdt|crypto wallet|processing fee|deposit first|guaranteed returns|double your)\b/i,
  },
  {
    code: 'SUSPICIOUS_URL_TLD',
    label: 'High-Risk or Lookalike Domain Extension',
    category: 'INFRASTRUCTURE',
    severity: 'MEDIUM',
    weight: 16,
    pattern: /\b[a-z0-9-]+\.(?:xyz|top|info|biz|online|site|verify|secure|test)\b/i,
  },
  {
    code: 'REMOTE_ACCESS_LURE',
    label: 'Remote Desktop Software or Tech Support Lure',
    category: 'TECH_SUPPORT',
    severity: 'HIGH',
    weight: 24,
    pattern: /\b(anydesk|teamviewer|ultraviewer|virus detected|call support immediately|toll-free)\b/i,
  },
  {
    code: 'TOO_GOOD_TO_BE_TRUE',
    label: 'Unrealistic Reward, Job Offer, or Lottery Claim',
    category: 'LURE',
    severity: 'MEDIUM',
    weight: 18,
    pattern: /\b(congratulations|you have won|jackpot|earn \$?\d{3,}|part-time remote|no experience needed|claim prize)\b/i,
  },
];

export function scoreToSeverity(score) {
  if (score >= 80) return 'CRITICAL';
  if (score >= 55) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

/**
 * Matches extracted identifiers and threat keywords against historical ScamIncident records.
 */
export async function findHistoricalMatches(text, identifiers) {
  const queryClauses = [];

  if (identifiers.domains?.length) {
    queryClauses.push({ 'extractedEntities.domains': { $in: identifiers.domains } });
  }
  if (identifiers.emails?.length) {
    queryClauses.push({ 'extractedEntities.emails': { $in: identifiers.emails } });
  }
  if (identifiers.phoneNumbers?.length) {
    queryClauses.push({
      'extractedEntities.phoneNumbers': { $in: identifiers.phoneNumbers },
    });
  }
  if (identifiers.cryptoWallets?.length) {
    queryClauses.push({
      'extractedEntities.cryptoWallets': { $in: identifiers.cryptoWallets },
    });
  }
  if (identifiers.brandMentions?.length) {
    queryClauses.push({
      'extractedEntities.brandMentions': { $in: identifiers.brandMentions },
    });
  }

  const candidates = queryClauses.length
    ? await ScamIncident.find({ $or: queryClauses }).limit(10).lean()
    : await ScamIncident.find().sort({ timestamp: -1 }).limit(10).lean();

  const lowerText = text.toLowerCase();
  const matches = [];

  for (const incident of candidates) {
    const matchedIdentifiers = [];
    const entities = incident.extractedEntities || {};

    for (const field of [
      'domains',
      'emails',
      'phoneNumbers',
      'cryptoWallets',
      'urls',
      'brandMentions',
    ]) {
      const incoming = new Set((identifiers[field] || []).map((v) => v.toLowerCase()));
      for (const val of entities[field] || []) {
        if (incoming.has(val.toLowerCase())) {
          matchedIdentifiers.push(val);
        }
      }
    }

    const indicatorHits = (incident.threatIndicators || []).filter((ind) =>
      lowerText.includes(ind.toLowerCase().split(' ')[0])
    );

    const score = Math.min(
      98,
      matchedIdentifiers.length * 28 + indicatorHits.length * 10
    );

    if (score >= 20) {
      matches.push({
        incidentRef: incident._id,
        incidentId: incident.incidentId,
        incidentTitle: incident.incidentTitle,
        scamCategory: incident.scamCategory,
        similarityScore: score,
        matchedIdentifiers,
        isDemoData: Boolean(incident.isDemoData),
      });
    }
  }

  return matches.sort((a, b) => b.similarityScore - a.similarityScore).slice(0, 5);
}

/**
 * Generates an investigation summary, using Gemini when configured or deterministic fallback.
 */
async function buildInvestigationSummary({
  communicationSource,
  threatScore,
  threatSeverity,
  detectedIndicators,
  historicalMatches,
  identifiers,
}) {
  const fallbackSummary =
    detectedIndicators.length === 0
      ? `Analyzed ${communicationSource} submission. No high-confidence scam indicators were triggered (score ${threatScore}/100, ${threatSeverity} severity).`
      : `Analyzed ${communicationSource} submission and detected ${detectedIndicators.length} threat indicator(s), yielding a threat score of ${threatScore}/100 (${threatSeverity}). Extracted ${identifiers.urls.length} URL(s), ${identifiers.emails.length} email(s), and ${identifiers.cryptoWallets.length} crypto wallet(s), with ${historicalMatches.length} historical incident match(es).`;

  const gemini = getGeminiClient();
  if (!gemini) {
    return {
      summary: fallbackSummary,
      aiMetadata: {
        provider: 'heuristic',
        model: 'deterministic-v1',
        enriched: false,
      },
    };
  }

  try {
    const prompt = `Summarize this scam investigation assessment concisely in 2-3 sentences for a cybersecurity analyst:\nSource: ${communicationSource}\nThreat Score: ${threatScore}/100 (${threatSeverity})\nIndicators: ${detectedIndicators.map((i) => i.label).join(', ') || 'None'}\nHistorical Matches: ${historicalMatches.map((m) => m.incidentTitle).join(', ') || 'None'}`;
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

  return {
    summary: fallbackSummary,
    aiMetadata: {
      provider: 'heuristic',
      model: 'deterministic-v1',
      enriched: false,
    },
  };
}

/**
 * Runs threat scoring, indicator extraction, and historical matching on submitted text.
 */
export async function analyzeEvidence({
  originalMessage,
  communicationSource,
  identifiers,
}) {
  const detectedIndicators = [];
  let rawScore = 0;

  for (const rule of HEURISTIC_RULES) {
    const match = originalMessage.match(rule.pattern);
    if (match) {
      detectedIndicators.push({
        code: rule.code,
        label: rule.label,
        category: rule.category,
        severity: rule.severity,
        evidence: match[0],
        weight: rule.weight,
      });
      rawScore += rule.weight;
    }
  }

  if (identifiers.urls.length > 0 && identifiers.brandMentions.length > 0) {
    const hasMismatch = identifiers.domains.some(
      (d) =>
        !identifiers.brandMentions.some((b) =>
          d.includes(b.toLowerCase().replace(/\s+/g, ''))
        )
    );
    if (hasMismatch) {
      detectedIndicators.push({
        code: 'BRAND_DOMAIN_MISMATCH',
        label: 'Brand Impersonation with Unrelated Domain',
        category: 'IMPERSONATION',
        severity: 'HIGH',
        evidence: identifiers.domains.join(', '),
        weight: 22,
      });
      rawScore += 22;
    }
  }

  if (identifiers.shortenedUrls?.length > 0) {
    detectedIndicators.push({
      code: 'SHORTENED_URL_OBFUSCATION',
      label: 'Shortened URL Obfuscating Final Destination',
      category: 'INFRASTRUCTURE',
      severity: 'HIGH',
      evidence: identifiers.shortenedUrls.join(', '),
      weight: 20,
    });
    rawScore += 20;
  }

  if (
    identifiers.upiIds?.length > 0 ||
    identifiers.bankAccounts?.length > 0 ||
    identifiers.ifscCodes?.length > 0
  ) {
    detectedIndicators.push({
      code: 'DIRECT_PAYMENT_DESTINATION',
      label: 'Direct Financial Transfer Handle (UPI / Bank Account / IFSC)',
      category: 'FINANCIAL_FRAUD',
      severity: 'MEDIUM',
      evidence: [
        ...(identifiers.upiIds || []),
        ...(identifiers.ifscCodes || []),
        ...(identifiers.bankAccounts || []),
      ]
        .slice(0, 3)
        .join(', '),
      weight: 16,
    });
    rawScore += 16;
  }

  if (identifiers.cardNumbers?.length > 0) {
    detectedIndicators.push({
      code: 'CARD_CREDENTIAL_EXPOSURE',
      label: 'Payment Card Number Candidate Detected',
      category: 'FINANCIAL_FRAUD',
      severity: 'HIGH',
      evidence: `Card candidate(s): ${identifiers.cardNumbers.length}`,
      weight: 22,
    });
    rawScore += 22;
  }

  if (identifiers.ipAddresses.length > 0 && identifiers.urls.length > 0) {
    detectedIndicators.push({
      code: 'IP_HOSTED_LINK',
      label: 'Raw IP Address Referenced Alongside Link',
      category: 'INFRASTRUCTURE',
      severity: 'HIGH',
      evidence: identifiers.ipAddresses[0],
      weight: 18,
    });
    rawScore += 18;
  }

  const historicalMatches = await findHistoricalMatches(
    originalMessage,
    identifiers
  );
  if (historicalMatches.length > 0) {
    rawScore += Math.min(20, Math.round(historicalMatches[0].similarityScore / 4));
  }

  const threatScore = Math.min(100, rawScore);
  const threatSeverity = scoreToSeverity(threatScore);

  const { summary, aiMetadata } = await buildInvestigationSummary({
    communicationSource,
    threatScore,
    threatSeverity,
    detectedIndicators,
    historicalMatches,
    identifiers,
  });

  return {
    threatScore,
    threatSeverity,
    detectedIndicators,
    historicalMatches,
    investigationSummary: summary,
    aiMetadata,
  };
}
