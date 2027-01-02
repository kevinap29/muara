import { CSRF_HEADER_NAME } from './constants';
import type {
  AdminSessionDto,
  ApiErrorPayload,
  AuditFilter,
  AuditLogDto,
  CapabilitiesDto,
  CreateOAuthClientRequest,
  CreateOAuthClientResult,
  CreatePatRequest,
  CreatePatResult,
  LiveAuditCaptureStatusDto,
  LiveAuditPayloadDto,
  OAuthClientDto,
  OverviewDto,
  PatDto,
  ProfileDto,
  RotateOAuthClientSecretResult,
  SetAuditCaptureRequest,
  SettingsResponseDto,
  SystemRestartResponseDto,
  UpdateOAuthClientRequest,
  UpdateSettingsRequest,
  UpstreamDto,
  UpstreamRefreshResult,
  UpstreamToolsResponseDto,
  UpsertProfileRequest,
  UpsertUpstreamRequest
} from './types';

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly validationErrors: Record<string, string[]> | null;
  readonly retryAfterSeconds: number | null;

  constructor(
    status: number,
    errorCode: string,
    message: string,
    validationErrors: Record<string, string[]> | null = null,
    retryAfterSeconds: number | null = null
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.validationErrors = validationErrors;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

interface ApiHandlers {
  getCsrfNonce: () => string;
  onUnauthorized: () => void;
  onCsrfInvalid: () => void;
}

let handlers: ApiHandlers = {
  getCsrfNonce: () => '',
  onUnauthorized: () => {},
  onCsrfInvalid: () => {}
};

export function configureApiHandlers(next: ApiHandlers): void {
  handlers = next;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  skipCsrf?: boolean;
  skipAuthRedirect?: boolean;
  signal?: AbortSignal;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function parseRetryAfter(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const parsed = Number.parseInt(headerValue.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < 1) return null;
  return parsed;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json'
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (MUTATING_METHODS.has(method) && !options.skipCsrf) {
    const nonce = handlers.getCsrfNonce();
    if (nonce) {
      headers[CSRF_HEADER_NAME] = nonce;
    }
  }

  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal
  });

  if (response.ok) {
    if (response.status === 204) {
      return undefined as T;
    }
    const text = await response.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  let payload: ApiErrorPayload | null = null;
  try {
    const text = await response.text();
    if (text) {
      payload = JSON.parse(text) as ApiErrorPayload;
    }
  } catch {
    payload = null;
  }

  const errorCode = payload?.errorCode ?? `HTTP_${response.status}`;
  const message = payload?.message ?? `Request failed with status ${response.status}.`;
  const retryAfterSeconds = response.status === 429 ? parseRetryAfter(response.headers.get('Retry-After')) : null;

  if (response.status === 401 && !options.skipAuthRedirect) {
    handlers.onUnauthorized();
  } else if (response.status === 403 && errorCode === 'CSRF_INVALID') {
    handlers.onCsrfInvalid();
  }

  throw new ApiError(response.status, errorCode, message, payload?.validationErrors ?? null, retryAfterSeconds);
}

export const api = {
  getSession: (signal?: AbortSignal) =>
    request<AdminSessionDto>('/admin/api/auth/session', { skipAuthRedirect: true, signal }),

  login: (passphrase: string) =>
    request<AdminSessionDto>('/admin/api/auth/login', {
      method: 'POST',
      body: { passphrase },
      skipCsrf: true,
      skipAuthRedirect: true
    }),

  logout: () =>
    request<void>('/admin/api/auth/logout', {
      method: 'POST',
      skipAuthRedirect: true
    }),

  getOverview: (signal?: AbortSignal) => request<OverviewDto>('/admin/api/overview', { signal }),

  getCapabilities: (signal?: AbortSignal) =>
    request<CapabilitiesDto>('/admin/api/capabilities', { signal }),

  getSettings: (signal?: AbortSignal) =>
    request<SettingsResponseDto>('/admin/api/settings', { signal }),

  updateSettings: (body: UpdateSettingsRequest) =>
    request<SettingsResponseDto>('/admin/api/settings', { method: 'PUT', body }),

  resetSetting: (key: string) =>
    request<SettingsResponseDto>(`/admin/api/settings?key=${encodeURIComponent(key)}`, {
      method: 'DELETE'
    }),

  restartSystem: () =>
    request<SystemRestartResponseDto>('/admin/api/system/restart', {
      method: 'POST'
    }),

  listUpstreams: (signal?: AbortSignal) => request<UpstreamDto[]>('/admin/api/upstreams', { signal }),

  getUpstreamTools: (idOrSlug: string, signal?: AbortSignal) =>
    request<UpstreamToolsResponseDto>(
      `/admin/api/upstreams/${encodeURIComponent(idOrSlug)}/tools`,
      { signal }
    ),

  createUpstream: (body: UpsertUpstreamRequest) =>
    request<UpstreamDto>('/admin/api/upstreams', { method: 'POST', body }),

  updateUpstream: (slug: string, body: UpsertUpstreamRequest) =>
    request<UpstreamDto>(`/admin/api/upstreams/${encodeURIComponent(slug)}`, { method: 'PUT', body }),

  toggleUpstream: (slug: string, enabled: boolean) =>
    request<UpstreamDto>(`/admin/api/upstreams/${encodeURIComponent(slug)}/toggle`, {
      method: 'PATCH',
      body: { enabled }
    }),

  refreshUpstream: (slug: string) =>
    request<UpstreamRefreshResult>(`/admin/api/upstreams/${encodeURIComponent(slug)}/refresh`, {
      method: 'POST'
    }),

  refreshAllUpstreams: () =>
    request<{ refreshed: boolean }>('/admin/api/upstreams/refresh', { method: 'POST' }),

  deleteUpstream: (slug: string) =>
    request<void>(`/admin/api/upstreams/${encodeURIComponent(slug)}`, { method: 'DELETE' }),

  listProfiles: (signal?: AbortSignal) => request<ProfileDto[]>('/admin/api/profiles', { signal }),

  createProfile: (body: UpsertProfileRequest) =>
    request<ProfileDto>('/admin/api/profiles', { method: 'POST', body }),

  updateProfile: (slug: string, body: UpsertProfileRequest) =>
    request<ProfileDto>(`/admin/api/profiles/${encodeURIComponent(slug)}`, { method: 'PUT', body }),

  deleteProfile: (slug: string) =>
    request<void>(`/admin/api/profiles/${encodeURIComponent(slug)}`, { method: 'DELETE' }),

  listPats: (signal?: AbortSignal) => request<PatDto[]>('/admin/api/pats', { signal }),

  createPat: (body: CreatePatRequest) =>
    request<CreatePatResult>('/admin/api/pats', { method: 'POST', body }),

  revokePat: (id: string) =>
    request<void>(`/admin/api/pats/${encodeURIComponent(id)}/revoke`, { method: 'POST' }),

  deletePat: (id: string) =>
    request<void>(`/admin/api/pats/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listOAuthClients: (signal?: AbortSignal) =>
    request<OAuthClientDto[]>('/admin/api/oauth-clients', { signal }),

  createOAuthClient: (body: CreateOAuthClientRequest) =>
    request<CreateOAuthClientResult>('/admin/api/oauth-clients', { method: 'POST', body }),

  updateOAuthClient: (clientId: string, body: UpdateOAuthClientRequest) =>
    request<OAuthClientDto>(`/admin/api/oauth-clients/${encodeURIComponent(clientId)}`, {
      method: 'PUT',
      body
    }),

  rotateOAuthClientSecret: (clientId: string) =>
    request<RotateOAuthClientSecretResult>(
      `/admin/api/oauth-clients/${encodeURIComponent(clientId)}/rotate-secret`,
      { method: 'POST' }
    ),

  revokeOAuthClient: (clientId: string) =>
    request<void>(`/admin/api/oauth-clients/${encodeURIComponent(clientId)}/revoke`, { method: 'POST' }),

  deleteOAuthClient: (clientId: string) =>
    request<void>(`/admin/api/oauth-clients/${encodeURIComponent(clientId)}`, { method: 'DELETE' }),

  getAuditCaptureStatus: (signal?: AbortSignal) =>
    request<LiveAuditCaptureStatusDto>('/admin/api/audit/capture', { signal }),

  setAuditCapture: (body: SetAuditCaptureRequest) =>
    request<LiveAuditCaptureStatusDto>('/admin/api/audit/capture', { method: 'POST', body }),

  clearAuditCapture: () =>
    request<void>('/admin/api/audit/capture', { method: 'DELETE' }),

  getAuditPayload: (requestId: string, signal?: AbortSignal) =>
    request<LiveAuditPayloadDto>(
      `/admin/api/audit/${encodeURIComponent(requestId)}/payload`,
      { signal }
    ),

  listAuditLogs: (
    params: { limit: number; beforeUtc?: string | null; filter: AuditFilter; search?: string | null },
    signal?: AbortSignal
  ) => {
    const query = new URLSearchParams();
    query.set('limit', String(params.limit));
    if (params.beforeUtc) query.set('beforeUtc', params.beforeUtc);
    if (params.filter.upstreamSlug.trim()) query.set('upstreamSlug', params.filter.upstreamSlug.trim());
    if (params.filter.profileSlug.trim()) query.set('profileSlug', params.filter.profileSlug.trim());
    if (params.filter.decision.trim()) query.set('decision', params.filter.decision.trim());
    const effectiveSearch = (params.search ?? params.filter.search ?? '').trim();
    if (effectiveSearch) query.set('search', effectiveSearch);
    return request<AuditLogDto[]>(`/admin/api/audit?${query.toString()}`, { signal });
  }
};
