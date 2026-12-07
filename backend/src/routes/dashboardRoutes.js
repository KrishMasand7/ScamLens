import { Router } from 'express';
import { fetchDashboardStats } from '../controllers/dashboardController.js';

const router = Router();

router.get('/stats', fetchDashboardStats);

export default router;
