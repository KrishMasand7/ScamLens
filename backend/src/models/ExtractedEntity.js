import mongoose from 'mongoose';
import { THREAT_SEVERITIES } from './Investigation.js';

export const ENTITY_TYPES = [
  'INDIAN_MOBILE',
  'EMAIL',
  'UPI_ID',
  'IFSC_CODE',
  'BANK_ACCOUNT',
  'CARD_NUMBER',
  'URL',
  'SHORTENED_URL',
  'DOMAIN',
  'IP_ADDRESS',
  'IMPERSONATED_ENTITY',
  'PHONE',
  'CRYPTO_WALLET',
  'PAYMENT_HANDLE',
  'BRAND',
];

const extractedEntitySchema = new mongoose.Schema(
  {
    entityId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },
    type: {
      type: String,
      enum: ENTITY_TYPES,
      required: true,
    },
    value: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
    },
    displayValue: {
      type: String,
      required: true,
      trim: true,
    },
    detectionMethod: {
      type: String,
      trim: true,
      default: '',
    },
    confidence: {
      type: Number,
      min: 0,
      max: 100,
      default: 80,
    },
    associatedIndicators: {
      type: [String],
      default: [],
    },
    riskScore: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },
    riskSeverity: {
      type: String,
      enum: THREAT_SEVERITIES,
      default: 'LOW',
    },
    occurrenceCount: {
      type: Number,
      min: 1,
      default: 1,
    },
    firstSeenAt: {
      type: Date,
      default: Date.now,
    },
    lastSeenAt: {
      type: Date,
      default: Date.now,
    },
    linkedInvestigations: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Investigation',
      },
    ],
    linkedIncidents: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'ScamIncident',
      },
    ],
    isDemoData: {
      type: Boolean,
      default: false,
    },
  },
  {
    timestamps: true,
  }
);

extractedEntitySchema.index({ type: 1, value: 1 }, { unique: true });
extractedEntitySchema.index({ occurrenceCount: -1, riskScore: -1 });
extractedEntitySchema.index({ linkedInvestigations: 1 });
extractedEntitySchema.index({ linkedIncidents: 1 });

export const ExtractedEntity = mongoose.model(
  'ExtractedEntity',
  extractedEntitySchema
);
