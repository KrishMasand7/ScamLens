import apiClient from './api';

export async function fetchDashboardStats() {
  return apiClient.get('/dashboard/stats');
}
