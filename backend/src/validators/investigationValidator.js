import { z } from 'zod';
import {
  COMMUNICATION_SOURCES,
  THREAT_SEVERITIES,
} from '../models/Investigation.js';

export const analyzeInvestigationSchema = z.object({
  originalMessage: z
    .string({ required_error: 'originalMessage is required' })
    .trim()
    .min(5, 'originalMessage must be at least 5 characters long')
    .max(20000, 'originalMessage must not exceed 20,000 characters'),
  communicationSource: z
    .enum(COMMUNICATION_SOURCES)
    .optional()
    .default('OTHER'),
});

export const listInvestigationsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  severity: z.enum(THREAT_SEVERITIES).optional(),
  source: z.enum(COMMUNICATION_SOURCES).optional(),
  search: z.string().trim().max(200).optional(),
  sortBy: z.enum(['date', 'score']).optional().default('date'),
  sortOrder: z.enum(['asc', 'desc']).optional().default('desc'),
});

export const resourceIdParamSchema = z.object({
  id: z.string().trim().min(1, 'Resource ID is required').max(100),
});

export const chatQuestionSchema = z.object({
  question: z
    .string({ required_error: 'question is required' })
    .trim()
    .min(2, 'Question must be at least 2 characters long')
    .max(600, 'Question must not exceed 600 characters'),
});
