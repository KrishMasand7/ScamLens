import mongoose from 'mongoose';

export const COMMUNICATION_SOURCES = [
  'EMAIL',
  'SMS',
  'WHATSAPP',
  'TELEGRAM',
  'SOCIAL_MEDIA',
  'PHONE_CALL',
  'WEBSITE',
  'OTHER',
];

export const THREAT_SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

const extractedIdentifiersSchema = new mongoose.Schema(
  {
    urls: { type: [String], default: [] },
    shortenedUrls: { type: [String], default: [] },
    domains: { type: [String], default: [] },
    emails: { type: [String], default: [] },
    phoneNumbers: { type: [String], default: [] },
    upiIds: { type: [String], default: [] },
    ifscCodes: { type: [String], default: [] },
    bankAccounts: { type: [String], default: [] },
    cardNumbers: { type: [String], default: [] },
    cryptoWallets: { type: [String], default: [] },
    ipAddresses: { type: [String], default: [] },
    paymentHandles: { type: [String], default: [] },
    impersonatedEntities: { type: [String], default: [] },
    brandMentions: { type: [String], default: [] },
  },
  { _id: false }
);

const structuredEntitySchema = new mongoose.Schema(
  {
    entityType: { type: String, required: true, trim: true },
    originalValue: { type: String, required: true, trim: true },
    normalizedValue: { type: String, required: true, trim: true },
    detectionMethod: { type: String, required: true, trim: true },
    confidence: { type: Number, min: 0, max: 100, required: true },
    associatedIndicators: { type: [String], default: [] },
  },
  { _id: false }
);

const detectedIndicatorSchema = new mongoose.Schema(
  {
    code: { type: String, required: true, trim: true },
    indicatorName: { type: String, required: true, trim: true },
    label: { type: String, required: true, trim: true },
    category: { type: String, required: true, trim: true },
    description: { type: String, trim: true, default: '' },
    evidencePhrase: { type: String, trim: true, default: '' },
    evidence: { type: String, trim: true, default: '' },
    evidenceItems: { type: [String], default: [] },
    pointsAssigned: { type: Number, min: 0, max: 100, default: 0 },
    weight: { type: Number, min: 0, max: 100, default: 0 },
    contributionPercent: { type: Number, min: 0, max: 100, default: 0 },
    severityContribution: { type: String, enum: THREAT_SEVERITIES, required: true },
    severity: { type: String, enum: THREAT_SEVERITIES, required: true },
    scoringBucket: { type: String, trim: true, default: '' },
    countedInScore: { type: Boolean, default: true },
  },
  { _id: false }
);

const matchedEntityDetailSchema = new mongoose.Schema(
  {
    value: { type: String, required: true, trim: true },
    entityType: { type: String, required: true, trim: true },
    sharedIncidentCount: { type: Number, min: 1, default: 1 },
    reason: { type: String, trim: true, default: '' },
  },
  { _id: false }
);

const historicalMatchSchema = new mongoose.Schema(
  {
    incidentRef: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ScamIncident',
      required: true,
    },
    incidentId: { type: String, required: true, trim: true },
    incidentTitle: { type: String, required: true, trim: true },
    scamCategory: { type: String, required: true, trim: true },
    similarityScore: { type: Number, min: 0, max: 100, required: true },
    matchedIdentifiers: { type: [String], default: [] },
    matchedEntities: { type: [matchedEntityDetailSchema], default: [] },
    matchReason: { type: String, trim: true, default: '' },
    isDemoData: { type: Boolean, default: true },
  },
  { _id: false }
);

const chatMessageSchema = new mongoose.Schema(
  {
    role: { type: String, enum: ['user', 'assistant'], required: true },
    content: { type: String, required: true, trim: true, maxlength: 4000 },
    provider: { type: String, trim: true, default: '' },
    model: { type: String, trim: true, default: '' },
    createdAt: { type: Date, default: Date.now },
  },
  { _id: true }
);

const investigationSchema = new mongoose.Schema(
  {
    investigationId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },
    originalMessage: {
      type: String,
      required: [true, 'Original submitted message is required'],
      trim: true,
      minlength: [5, 'Submitted message must be at least 5 characters'],
      maxlength: [20000, 'Submitted message cannot exceed 20,000 characters'],
    },
    communicationSource: {
      type: String,
      enum: COMMUNICATION_SOURCES,
      default: 'OTHER',
      required: true,
    },
    extractedIdentifiers: {
      type: extractedIdentifiersSchema,
      default: () => ({}),
    },
    extractedEntities: {
      type: [structuredEntitySchema],
      default: [],
    },
    threatScore: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
      default: 0,
    },
    threatSeverity: {
      type: String,
      enum: THREAT_SEVERITIES,
      required: true,
      default: 'LOW',
    },
    riskCategory: {
      type: String,
      trim: true,
      default: 'BENIGN',
    },
    riskFactors: {
      type: [mongoose.Schema.Types.Mixed],
      default: [],
    },
    detectedIndicators: {
      type: [detectedIndicatorSchema],
      default: [],
    },
    positiveSignals: {
      type: [mongoose.Schema.Types.Mixed],
      default: [],
    },
    negativeSignals: {
      type: [mongoose.Schema.Types.Mixed],
      default: [],
    },
    historicalMatches: {
      type: [historicalMatchSchema],
      default: [],
    },
    recommendations: {
      type: [String],
      default: [],
    },
    explanation: {
      type: String,
      trim: true,
      default: '',
    },
    investigationSummary: {
      type: String,
      required: true,
      trim: true,
    },
    scoringExplanation: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    analyst: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    extractedEntityRefs: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'ExtractedEntity',
      },
    ],
    aiMetadata: {
      provider: { type: String, default: 'heuristic' },
      model: { type: String, default: 'deterministic-v1' },
      enriched: { type: Boolean, default: false },
    },
    chatMessages: {
      type: [chatMessageSchema],
      default: [],
    },
  },
  {
    timestamps: true,
  }
);

investigationSchema.index({ createdAt: -1 });
investigationSchema.index({ threatSeverity: 1, createdAt: -1 });
investigationSchema.index({ communicationSource: 1, createdAt: -1 });
investigationSchema.index({ threatScore: -1 });
investigationSchema.index({ 'extractedIdentifiers.domains': 1 });
investigationSchema.index({ 'extractedIdentifiers.emails': 1 });

export const Investigation = mongoose.model('Investigation', investigationSchema);
