import { Router } from 'express';
import {
  analyzeInvestigation,
  getInvestigations,
  getInvestigation,
  fetchInvestigationGraph,
  postInvestigationChat,
  deleteInvestigationChat,
  removeInvestigation,
} from '../controllers/investigationController.js';
import { validateRequest } from '../middleware/validateRequest.js';
import { analyzeRateLimiter, chatRateLimiter } from '../middleware/rateLimiter.js';
import {
  analyzeInvestigationSchema,
  chatQuestionSchema,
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
  '/:id/graph',
  validateRequest({ params: resourceIdParamSchema }),
  fetchInvestigationGraph
);

router.post(
  '/:id/chat',
  chatRateLimiter,
  validateRequest({ params: resourceIdParamSchema, body: chatQuestionSchema }),
  postInvestigationChat
);

router.delete(
  '/:id/chat',
  validateRequest({ params: resourceIdParamSchema }),
  deleteInvestigationChat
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
