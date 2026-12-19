import apiClient from './api';

export async function fetchInvestigationGraph(id) {
  return apiClient.get(`/investigations/${encodeURIComponent(id)}/graph`);
}

export async function fetchGraphOverview({ limit = 25 } = {}) {
  return apiClient.get('/graph/overview', { params: { limit } });
}
