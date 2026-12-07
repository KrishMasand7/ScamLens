import { z } from 'zod';
import { SCAM_CATEGORIES } from '../models/ScamIncident.js';
import { THREAT_SEVERITIES } from '../models/Investigation.js';

export const listIncidentsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  category: z.enum(SCAM_CATEGORIES).optional(),
  severity: z.enum(THREAT_SEVERITIES).optional(),
  isDemoData: z
    .enum(['true', 'false'])
    .transform((val) => val === 'true')
    .optional(),
  search: z.string().trim().max(200).optional(),
});
