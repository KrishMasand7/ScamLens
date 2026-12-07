import { AuditLog } from '../models/AuditLog.js';
import { getDatabaseStatus } from '../config/db.js';
import { logger } from '../utils/logger.js';

/**
 * Persists an audit trail event without interrupting the caller if logging fails.
 */
export async function recordAuditLog({
  action,
  resourceType,
  resourceId = null,
  actorId = null,
  status = 'SUCCESS',
  req = null,
  details = {},
}) {
  if (getDatabaseStatus() !== 'connected') {
    return null;
  }

  try {
    return await AuditLog.create({
      action,
      resourceType,
      resourceId,
      actorId,
      status,
      ipAddress: req?.ip || null,
      userAgent: req?.get?.('user-agent') || null,
      details,
    });
  } catch (error) {
    logger.warn(`AuditLog write skipped: ${error.message}`);
    return null;
  }
}
