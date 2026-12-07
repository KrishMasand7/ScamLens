import mongoose from 'mongoose';
import { COMMUNICATION_SOURCES, THREAT_SEVERITIES } from './Investigation.js';

export const SCAM_CATEGORIES = [
  'PHISHING',
  'IMPERSONATION',
  'CRYPTO_SCAM',
  'JOB_SCAM',
  'TECH_SUPPORT',
  'INVESTMENT_FRAUD',
  'PAYMENT_FRAUD',
  'DELIVERY_SCAM',
  'ROMANCE_SCAM',
  'LOTTERY_SCAM',
];

const incidentEntitiesSchema = new mongoose.Schema(
  {
    urls: { type: [String], default: [] },
    domains: { type: [String], default: [] },
    emails: { type: [String], default: [] },
    phoneNumbers: { type: [String], default: [] },
    cryptoWallets: { type: [String], default: [] },
    ipAddresses: { type: [String], default: [] },
    paymentHandles: { type: [String], default: [] },
    brandMentions: { type: [String], default: [] },
  },
  { _id: false }
);

const scamIncidentSchema = new mongoose.Schema(
  {
    incidentId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },
    incidentTitle: {
      type: String,
      required: [true, 'Incident title is required'],
      trim: true,
      maxlength: 200,
    },
    scamCategory: {
      type: String,
      enum: SCAM_CATEGORIES,
      required: [true, 'Scam category is required'],
    },
    sampleCommunication: {
      type: String,
      required: [true, 'Sample communication is required'],
      trim: true,
    },
    communicationSource: {
      type: String,
      enum: COMMUNICATION_SOURCES,
      default: 'EMAIL',
    },
    extractedEntities: {
      type: incidentEntitiesSchema,
      default: () => ({}),
    },
    threatIndicators: {
      type: [String],
      default: [],
    },
    severity: {
      type: String,
      enum: THREAT_SEVERITIES,
      required: true,
      default: 'HIGH',
    },
    description: {
      type: String,
      required: [true, 'Incident description is required'],
      trim: true,
    },
    timestamp: {
      type: Date,
      required: true,
      default: Date.now,
    },
    isDemoData: {
      type: Boolean,
      required: true,
      default: true,
    },
    demoLabel: {
      type: String,
      trim: true,
      default: 'DEMONSTRATION DATA - FICTIONAL SCAM INCIDENT',
    },
  },
  {
    timestamps: true,
  }
);

scamIncidentSchema.index({ scamCategory: 1, severity: 1 });
scamIncidentSchema.index({ severity: 1, timestamp: -1 });
scamIncidentSchema.index({ isDemoData: 1, timestamp: -1 });
scamIncidentSchema.index({ 'extractedEntities.domains': 1 });
scamIncidentSchema.index({ 'extractedEntities.emails': 1 });
scamIncidentSchema.index({ 'extractedEntities.phoneNumbers': 1 });
scamIncidentSchema.index({ 'extractedEntities.cryptoWallets': 1 });

export const ScamIncident = mongoose.model('ScamIncident', scamIncidentSchema);
