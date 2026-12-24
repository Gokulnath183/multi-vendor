import axios from 'axios';
import type {
  AIRecommendation,
  AuditDetail,
  AuditSummary,
  ComplianceRule,
  ComplianceSummary,
  ConfigurationDetail,
  ConfigurationSummary,
  DashboardData,
  Device,
  ReportRecord,
  SecurityFinding,
  SettingsInfo,
  TokenResponse,
  User,
} from '../types';

const TOKEN_KEY = 'netguard_auth_token';

export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_URL || '',
  headers: { 'Content-Type': 'application/json' },
});

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export function extractApiError(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const detail = err.response?.data?.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail) && detail.length > 0) {
      return detail.map((d) => d.msg || String(d)).join(', ');
    }
    return err.message || 'Request failed.';
  }
  if (err instanceof Error) return err.message;
  return 'An unexpected error occurred.';
}

export const authApi = {
  login: (email: string, password: string) =>
    apiClient.post<TokenResponse>('/api/auth/login', { email, password }).then((r) => r.data),
  register: (email: string, full_name: string, password: string) =>
    apiClient.post<TokenResponse>('/api/auth/register', { email, full_name, password }).then((r) => r.data),
  me: () => apiClient.get<User>('/api/auth/me').then((r) => r.data),
};

export const dashboardApi = {
  get: () => apiClient.get<DashboardData>('/api/dashboard').then((r) => r.data),
};

export const devicesApi = {
  list: (params?: { vendor?: string; search?: string }) =>
    apiClient.get<Device[]>('/api/devices', { params }).then((r) => r.data),
  create: (payload: Omit<Device, 'id' | 'created_at' | 'updated_at' | 'configuration_count' | 'last_audit_date' | 'latest_config_id' | 'latest_config_filename' | 'latest_compliance' | 'latest_risk_score'>) =>
    apiClient.post<Device>('/api/devices', payload).then((r) => r.data),
  update: (id: string, payload: Partial<Device>) =>
    apiClient.put<Device>(`/api/devices/${id}`, payload).then((r) => r.data),
  remove: (id: string) => apiClient.delete(`/api/devices/${id}`),
};

export const configsApi = {
  list: () => apiClient.get<ConfigurationSummary[]>('/api/configurations').then((r) => r.data),
  get: (id: string) => apiClient.get<ConfigurationDetail>(`/api/configurations/${id}`).then((r) => r.data),
  upload: (
    file: File,
    deviceId: string | undefined,
    vendorOverride: string | undefined,
    onProgress?: (pct: number) => void
  ) => {
    const fd = new FormData();
    fd.append('file', file);
    if (deviceId) fd.append('device_id', deviceId);
    if (vendorOverride && vendorOverride !== 'auto') fd.append('vendor_override', vendorOverride);
    return apiClient
      .post<ConfigurationDetail>('/api/configurations/upload', fd, {
        headers: { 'Content-Type': 'multipart/form-data' },
        onUploadProgress: (evt) => {
          if (evt.total && onProgress) {
            onProgress(Math.round((evt.loaded * 100) / evt.total));
          }
        },
      })
      .then((r) => r.data);
  },
};

export const auditsApi = {
  run: (configId: string) =>
    apiClient.post<AuditDetail>(`/api/audits/run/${configId}`).then((r) => r.data),
  list: (params?: { vendor?: string; device_id?: string }) =>
    apiClient.get<AuditSummary[]>('/api/audits', { params }).then((r) => r.data),
  get: (auditId: string) =>
    apiClient.get<AuditDetail>(`/api/audits/${auditId}`).then((r) => r.data),
  findings: (auditId: string, params?: { status?: string; severity?: string }) =>
    apiClient.get<SecurityFinding[]>(`/api/audits/${auditId}/findings`, { params }).then((r) => r.data),
};

export const complianceApi = {
  rules: (params?: { vendor?: string; implementation_status?: string }) =>
    apiClient.get<ComplianceRule[]>('/api/compliance/rules', { params }).then((r) => r.data),
  summary: () => apiClient.get<ComplianceSummary>('/api/compliance/summary').then((r) => r.data),
};

export const aiApi = {
  explainFinding: (findingId: string) =>
    apiClient.post<AIRecommendation>(`/api/ai/explain/${findingId}`).then((r) => r.data),
  auditSummary: (auditId: string) =>
    apiClient.post<AIRecommendation>(`/api/ai/audit-summary/${auditId}`).then((r) => r.data),
  history: (auditId?: string) =>
    apiClient.get<AIRecommendation[]>('/api/ai/recommendations', { params: auditId ? { audit_id: auditId } : undefined }).then((r) => r.data),
};

export const reportsApi = {
  list: () => apiClient.get<ReportRecord[]>('/api/reports').then((r) => r.data),
  generate: (auditId: string) =>
    apiClient.post<ReportRecord>(`/api/reports/generate/${auditId}`).then((r) => r.data),
  download: async (report: ReportRecord) => {
    const resp = await apiClient.get(`/api/reports/${report.id}/download`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: 'application/pdf' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = report.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  },
};

export const systemApi = {
  health: () => apiClient.get<{ status: string; database: string; gemini_configured: boolean; gemini_model: string; version: string }>('/api/health').then((r) => r.data),
  settings: () => apiClient.get<SettingsInfo>('/api/settings').then((r) => r.data),
};
