import { ApiResponse } from '../utils/ApiResponse.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { getGraphOverview } from '../services/graphService.js';

export const fetchGraphOverview = asyncHandler(async (req, res) => {
  const overview = await getGraphOverview(req.query);

  return ApiResponse.success(res, {
    message: 'Threat graph overview generated successfully',
    data: overview,
  });
});
