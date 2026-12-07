import { ApiResponse } from '../utils/ApiResponse.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { listIncidents, getIncidentById } from '../services/incidentService.js';

export const getIncidents = asyncHandler(async (req, res) => {
  const result = await listIncidents(req.query);

  return ApiResponse.success(res, {
    message: 'Scam incidents retrieved successfully',
    data: result,
  });
});

export const getIncident = asyncHandler(async (req, res) => {
  const incident = await getIncidentById(req.params.id);

  return ApiResponse.success(res, {
    message: 'Scam incident retrieved successfully',
    data: incident,
  });
});
