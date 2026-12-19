import { ApiResponse } from '../utils/ApiResponse.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import {
  createAndAnalyzeInvestigation,
  listInvestigations,
  getInvestigationById,
  deleteInvestigationById,
} from '../services/investigationService.js';
import { getInvestigationGraph } from '../services/graphService.js';
import {
  chatWithInvestigation,
  clearInvestigationChat,
} from '../services/investigationChatService.js';

export const analyzeInvestigation = asyncHandler(async (req, res) => {
  const { originalMessage, communicationSource } = req.body;

  const investigation = await createAndAnalyzeInvestigation({
    originalMessage,
    communicationSource,
    req,
  });

  return ApiResponse.success(res, {
    statusCode: 201,
    message: 'Investigation analyzed and stored successfully',
    data: investigation,
  });
});

export const getInvestigations = asyncHandler(async (req, res) => {
  const result = await listInvestigations(req.query);

  return ApiResponse.success(res, {
    message: 'Investigations retrieved successfully',
    data: result,
  });
});

export const getInvestigation = asyncHandler(async (req, res) => {
  const investigation = await getInvestigationById(req.params.id);

  return ApiResponse.success(res, {
    message: 'Investigation retrieved successfully',
    data: investigation,
  });
});

export const fetchInvestigationGraph = asyncHandler(async (req, res) => {
  const graph = await getInvestigationGraph(req.params.id);

  return ApiResponse.success(res, {
    message: 'Investigation threat graph generated successfully',
    data: graph,
  });
});

export const postInvestigationChat = asyncHandler(async (req, res) => {
  const result = await chatWithInvestigation(req.params.id, {
    question: req.body.question,
  });

  return ApiResponse.success(res, {
    message: 'Investigation assistant response generated successfully',
    data: result,
  });
});

export const deleteInvestigationChat = asyncHandler(async (req, res) => {
  const result = await clearInvestigationChat(req.params.id);

  return ApiResponse.success(res, {
    message: 'Investigation chat cleared successfully',
    data: result,
  });
});

export const removeInvestigation = asyncHandler(async (req, res) => {
  const deleted = await deleteInvestigationById(req.params.id, req);

  return ApiResponse.success(res, {
    message: 'Investigation deleted successfully',
    data: {
      investigationId: deleted.investigationId,
      deleted: true,
    },
  });
});
