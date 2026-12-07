import { ExtractedEntity } from '../models/ExtractedEntity.js';
import { generatePrefixedId } from '../utils/idGenerator.js';
import { extractDigitalEvidence } from './evidenceExtractionService.js';

/**
 * Extracts grouped identifiers from text using evidenceExtractionService.
 */
export function extractIdentifiersFromText(text = '') {
  return extractDigitalEvidence(text).groupedIdentifiers;
}

/**
 * Flattens grouped identifiers (used by incident seeding) into typed records.
 */
export function flattenIdentifiers(identifiers = {}) {
  const mapping = [
    ['URL', identifiers.urls],
    ['SHORTENED_URL', identifiers.shortenedUrls],
    ['DOMAIN', identifiers.domains],
    ['EMAIL', identifiers.emails],
    ['PHONE', identifiers.phoneNumbers],
    ['UPI_ID', identifiers.upiIds],
    ['IFSC_CODE', identifiers.ifscCodes],
    ['BANK_ACCOUNT', identifiers.bankAccounts],
    ['CARD_NUMBER', identifiers.cardNumbers],
    ['CRYPTO_WALLET', identifiers.cryptoWallets],
    ['IP_ADDRESS', identifiers.ipAddresses],
    ['PAYMENT_HANDLE', identifiers.paymentHandles],
    ['IMPERSONATED_ENTITY', identifiers.impersonatedEntities],
    ['BRAND', identifiers.brandMentions],
  ];

  const flattened = [];
  for (const [type, values] of mapping) {
    for (const val of values || []) {
      flattened.push({
        type,
        value: val.toLowerCase(),
        displayValue: val,
        detectionMethod: 'GROUPED_IDENTIFIER_SYNC',
        confidence: 85,
        associatedIndicators: [],
      });
    }
  }
  return flattened;
}

/**
 * Upserts extracted entities into ExtractedEntity and links them to an Investigation or ScamIncident.
 */
export async function syncExtractedEntities({
  extractedEntities = null,
  identifiers = null,
  riskScore = 0,
  riskSeverity = 'LOW',
  investigationObjectId = null,
  incidentObjectId = null,
  isDemoData = false,
}) {
  const entries = Array.isArray(extractedEntities)
    ? extractedEntities.map((item) => ({
        type: item.entityType,
        value: item.normalizedValue.toLowerCase(),
        displayValue: item.normalizedValue,
        detectionMethod: item.detectionMethod || '',
        confidence: item.confidence ?? 80,
        associatedIndicators: item.associatedIndicators || [],
      }))
    : flattenIdentifiers(identifiers || {});

  const refs = [];
  const now = new Date();

  for (const entry of entries) {
    const update = {
      $setOnInsert: {
        entityId: generatePrefixedId('ENT'),
        type: entry.type,
        value: entry.value,
        displayValue: entry.displayValue,
        firstSeenAt: now,
      },
      $set: {
        lastSeenAt: now,
        isDemoData,
        detectionMethod: entry.detectionMethod,
        confidence: entry.confidence,
      },
      $max: {
        riskScore,
      },
      $inc: {
        occurrenceCount: 1,
      },
    };

    if (entry.associatedIndicators?.length) {
      update.$addToSet = {
        associatedIndicators: { $each: entry.associatedIndicators },
      };
    }

    if (investigationObjectId) {
      update.$addToSet = {
        ...(update.$addToSet || {}),
        linkedInvestigations: investigationObjectId,
      };
    }

    if (incidentObjectId) {
      update.$addToSet = {
        ...(update.$addToSet || {}),
        linkedIncidents: incidentObjectId,
      };
    }

    const doc = await ExtractedEntity.findOneAndUpdate(
      { type: entry.type, value: entry.value },
      update,
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    if (doc.riskSeverity !== riskSeverity && riskScore >= doc.riskScore) {
      doc.riskSeverity = riskSeverity;
      await doc.save();
    }

    refs.push(doc._id);
  }

  return refs;
}
