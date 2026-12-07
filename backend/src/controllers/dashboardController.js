import { ApiResponse } from '../utils/ApiResponse.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { getDashboardStats } from '../services/dashboardService.js';

export const fetchDashboardStats = asyncHandler(async (_req, res) => {
  const stats = await getDashboardStats();

  return ApiResponse.success(res, {
    message: 'Dashboard statistics retrieved successfully',
    data: stats,
  });
});
