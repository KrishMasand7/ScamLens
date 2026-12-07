import mongoose from 'mongoose';

const auditLogSchema = new mongoose.Schema(
  {
    action: {
      type: String,
      required: true,
      enum: [
        'ANALYZE_EVIDENCE',
        'LIST_INVESTIGATIONS',
        'VIEW_INVESTIGATION',
        'DELETE_INVESTIGATION',
        'LIST_INCIDENTS',
        'VIEW_INCIDENT',
        'VIEW_DASHBOARD_STATS',
        'SEED_DATABASE',
        'SYSTEM_ERROR',
      ],
    },
    resourceType: {
      type: String,
      required: true,
      enum: ['INVESTIGATION', 'SCAM_INCIDENT', 'EXTRACTED_ENTITY', 'SYSTEM', 'DASHBOARD'],
    },
    resourceId: {
      type: String,
      trim: true,
      default: null,
    },
    actorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    status: {
      type: String,
      enum: ['SUCCESS', 'FAILURE'],
      default: 'SUCCESS',
    },
    ipAddress: {
      type: String,
      trim: true,
      default: null,
    },
    userAgent: {
      type: String,
      trim: true,
      default: null,
    },
    details: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
  }
);

auditLogSchema.index({ createdAt: -1 });
auditLogSchema.index({ action: 1, createdAt: -1 });
auditLogSchema.index({ resourceType: 1, resourceId: 1 });

export const AuditLog = mongoose.model('AuditLog', auditLogSchema);
