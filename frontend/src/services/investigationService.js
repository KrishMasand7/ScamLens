import apiClient from './api';

const SOURCE_TO_API_MAP = {
  SMS: 'SMS',
  WHATSAPP: 'WHATSAPP',
  EMAIL: 'EMAIL',
  TRANSACTION_ALERT: 'OTHER',
  OTHER: 'OTHER',
};

export function mapSourceToApi(source) {
  return SOURCE_TO_API_MAP[source] || 'OTHER';
}

export async function analyzeInvestigationEvidence({
  originalMessage,
  communicationSource,
}) {
  return apiClient.post('/investigations/analyze', {
    originalMessage,
    communicationSource: mapSourceToApi(communicationSource),
  });
}

export async function fetchInvestigations({
  page = 1,
  limit = 10,
  severity,
  source,
  search,
  sortBy = 'date',
  sortOrder = 'desc',
} = {}) {
  const params = { page, limit, sortBy, sortOrder };
  if (severity) params.severity = severity;
  if (source) params.source = source;
  if (search && search.trim()) params.search = search.trim();

  return apiClient.get('/investigations', { params });
}

export async function fetchInvestigationById(id) {
  return apiClient.get(`/investigations/${encodeURIComponent(id)}`);
}

export async function deleteInvestigation(id) {
  return apiClient.delete(`/investigations/${encodeURIComponent(id)}`);
}

export async function sendInvestigationChatMessage(id, question) {
  return apiClient.post(`/investigations/${encodeURIComponent(id)}/chat`, {
    question,
  });
}

export async function clearInvestigationChatHistory(id) {
  return apiClient.delete(`/investigations/${encodeURIComponent(id)}/chat`);
}
