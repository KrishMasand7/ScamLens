import { Router } from 'express';
import {
  analyzeInvestigation,
  getInvestigations,
  getInvestigation,
  removeInvestigation,
} from '../controllers/investigationController.js';
import { validateRequest } from '../middleware/validateRequest.js';
import { analyzeRateLimiter } from '../middleware/rateLimiter.js';
import {
  analyzeInvestigationSchema,
  listInvestigationsQuerySchema,
  resourceIdParamSchema,
} from '../validators/investigationValidator.js';

const router = Router();

router.post(
  '/analyze',
  analyzeRateLimiter,
  validateRequest({ body: analyzeInvestigationSchema }),
  analyzeInvestigation
);

router.get(
  '/',
  validateRequest({ query: listInvestigationsQuerySchema }),
  getInvestigations
);

router.get(
  '/:id',
  validateRequest({ params: resourceIdParamSchema }),
  getInvestigation
);

router.delete(
  '/:id',
  validateRequest({ params: resourceIdParamSchema }),
  removeInvestigation
);

export default router;
