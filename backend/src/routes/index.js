import { Router } from 'express';
import healthRoutes from './healthRoutes.js';
import investigationRoutes from './investigationRoutes.js';
import incidentRoutes from './incidentRoutes.js';
import dashboardRoutes from './dashboardRoutes.js';
import graphRoutes from './graphRoutes.js';

const router = Router();

router.use('/health', healthRoutes);
router.use('/investigations', investigationRoutes);
router.use('/incidents', incidentRoutes);
router.use('/dashboard', dashboardRoutes);
router.use('/graph', graphRoutes);

export default router;
