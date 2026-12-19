import apiClient from './api';

export async function fetchIncidents({
  page = 1,
  limit = 20,
  category,
  severity,
  isDemoData,
  search,
} = {}) {
  const params = { page, limit };
  if (category) params.category = category;
  if (severity) params.severity = severity;
  if (typeof isDemoData === 'boolean') params.isDemoData = String(isDemoData);
  if (search && search.trim()) params.search = search.trim();

  return apiClient.get('/incidents', { params });
}

export async function fetchIncidentById(id) {
  return apiClient.get(`/incidents/${encodeURIComponent(id)}`);
}
