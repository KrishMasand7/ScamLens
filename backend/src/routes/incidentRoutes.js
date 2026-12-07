import { Router } from 'express';
import { getIncidents, getIncident } from '../controllers/incidentController.js';
import { validateRequest } from '../middleware/validateRequest.js';
import { listIncidentsQuerySchema } from '../validators/incidentValidator.js';
import { resourceIdParamSchema } from '../validators/investigationValidator.js';

const router = Router();

router.get(
  '/',
  validateRequest({ query: listIncidentsQuerySchema }),
  getIncidents
);

router.get(
  '/:id',
  validateRequest({ params: resourceIdParamSchema }),
  getIncident
);

export default router;
