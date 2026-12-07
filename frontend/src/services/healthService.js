import apiClient from './api';

export async function fetchSystemHealth() {
  return apiClient.get('/health');
}
