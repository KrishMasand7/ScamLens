import { Router } from 'express';
import { z } from 'zod';
import { fetchGraphOverview } from '../controllers/graphController.js';
import { validateRequest } from '../middleware/validateRequest.js';

const graphOverviewQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(25).default(25),
});

const router = Router();

router.get(
  '/overview',
  validateRequest({ query: graphOverviewQuerySchema }),
  fetchGraphOverview
);

export default router;
