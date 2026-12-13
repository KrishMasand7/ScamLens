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
