import mongoose from 'mongoose';
import { ApiResponse } from '../utils/ApiResponse.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { getDatabaseStatus } from '../config/db.js';
import { getAiProviderStatus } from '../config/ai.js';
import { env } from '../config/env.js';

export const getHealthStatus = asyncHandler(async (_req, res) => {
  const dbStatus = getDatabaseStatus();
  const isDbConnected = dbStatus === 'connected';

  return ApiResponse.success(res, {
    message: isDbConnected
      ? 'ScamLens AI API and database are operational'
      : 'ScamLens AI API is operational (database disconnected)',
    data: {
      service: 'scamlens-ai-backend',
      environment: env.nodeEnv,
      uptimeSeconds: Math.floor(process.uptime()),
      database: dbStatus,
      databaseName: isDbConnected ? mongoose.connection.name : null,
      aiProviders: getAiProviderStatus(),
    },
  });
});
