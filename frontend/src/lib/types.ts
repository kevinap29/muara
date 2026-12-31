export type AuthType = 'none' | 'bearer' | 'custom_header';
export type TransportType = 'streamable_http' | 'stdio';
export type ToolPrefixMode = 'none' | 'prefix' | 'auto';
export type HealthState = 'unknown' | 'online' | 'degraded' | 'offline' | 'paused';
export type AuditDecision = 'allow' | 'deny' | 'error';
export type TabId = 'overview' | 'upstreams' | 'profiles' | 'auth' | 'audit';
export type SseStatus = 'disconnected' | 'connecting' | 'connected' | 'reconnecting';
export type AuthGateState = 'checking' | 'unauthenticated' | 'authenticated';

export interface AdminSessionDto {
  authenticated: boolean;
  csrfNonce: string;
  expiresUtc: string;
}

export interface ApiErrorPayload {
  errorCode: string;
  message: string;
  validationErrors?: Record<string, string[]> | null;
}

export interface OverviewDto {
  version: string;
  uptimeSeconds: number;
  publicPort: number;
  adminPort: number;
  publicBaseUrl: string;
  upstreamsTotal: number;
  upstreamsOnline: number;
  upstreamsDegraded: number;
  upstreamsOffline: number;
  upstreamsPaused: number;
  profilesCount: number;
  activePatsCount: number;
  activeOAuthClientsCount: number;
  totalTools: number;
  allowPrivateNetworkUpstreams: boolean;
  activeSessionsCount?: number;
}

export interface CapabilitiesDto {
  version: string;
  allowStdioUpstreams: boolean;
  allowedStdioCommands: string[];
  enableDynamicClientRegistration: boolean;
  maxDynamicOAuthClients: number;
  dynamicClientTtlDays: number;
  dcrRateLimitPerMinute: number;
  registrationEndpoint: string | null;
}

export interface UpstreamDto {
  id: string;
  slug: string;
  displayName: string;
  url: string;
  transportType: TransportType;
  stdioCommand?: string | null;
  stdioArgs?: string[] | null;
  stdioWorkingDir?: string | null;
  stdioEnv?: Record<string, string> | null;
  hasEnvSecrets: boolean;
  enabled: boolean;
  authType: AuthType;
  authHeaderName: string | null;
  hasSecret: boolean;
  toolPrefixMode: ToolPrefixMode;
  discoveryTimeoutSec: number;
  callTimeoutSec: number;
  healthState: HealthState;
  lastCheckedUtc: string | null;
  lastError: string | null;
  discoveredToolCount: number;
}

export interface UpsertUpstreamRequest {
  slug: string;
  displayName: string;
  url?: string | null;
  transportType?: TransportType;
  stdioCommand?: string | null;
  stdioArgs?: string[] | null;
  stdioWorkingDir?: string | null;
  stdioEnv?: Record<string, string> | null;
  stdioSecretEnv?: Record<string, string> | null;
  clearEnvSecrets?: boolean;
  enabled: boolean;
  authType: AuthType;
  authHeaderName: string | null;
  secretPlaintext: string | null;
  clearSecret: boolean;
  toolPrefixMode: ToolPrefixMode;
  discoveryTimeoutSec: number;
  callTimeoutSec: number;
  attachToDefaultProfileOnCreate: boolean;
}

export interface UpstreamToolDto {
  name: string;
  description: string | null;
  inputSchemaJson: string | null;
  inputSchemaTruncated: boolean;
  readOnlyHint: boolean | null;
}

export interface UpstreamToolsResponseDto {
  upstreamId: string;
  slug: string;
  healthState: HealthState;
  lastCheckedUtc: string | null;
  tools: UpstreamToolDto[];
}

export interface UpstreamRefreshResult {
  slug: string;
  reachable: boolean;
  serverName: string | null;
  serverVersion: string | null;
  latencyMs: number;
  discoveredToolCount: number;
  errorCode: string | null;
  message: string | null;
}

export interface ProfileDto {
  id: string;
  slug: string;
  displayName: string;
  isDefault: boolean;
  description: string | null;
  endpointPath: string;
  upstreamSlugs: string[];
  activeToolCount: number;
}

export interface UpsertProfileRequest {
  slug: string;
  displayName: string;
  description: string | null;
  upstreamSlugs: string[];
}

export interface PatDto {
  id: string;
  name: string;
  tokenPrefix: string;
  profileSlug: string | null;
  expiresUtc: string | null;
  revokedUtc: string | null;
  lastUsedUtc: string | null;
  createdUtc: string;
}

export interface CreatePatRequest {
  name: string;
  profileSlug: string | null;
  expiresUtc: string | null;
}

export interface CreatePatResult {
  pat: PatDto;
  plaintextToken: string;
}

export interface OAuthClientDto {
  clientId: string;
  clientName: string;
  hasClientSecret: boolean;
  redirectUris: string[];
  allowedProfileSlug: string | null;
  isDynamic: boolean;
  tokenEndpointAuthMethod: string;
  expiresUtc?: string | null;
  createdUtc: string;
  revokedUtc: string | null;
}

export interface CreateOAuthClientRequest {
  clientName: string;
  redirectUris: string[];
  allowedProfileSlug: string | null;
  confidential: boolean;
}

export interface CreateOAuthClientResult {
  client: OAuthClientDto;
  clientSecret: string | null;
}

export interface RotateOAuthClientSecretResult {
  clientId: string;
  clientSecret: string;
}

export interface AuditLogDto {
  id: string;
  timestampUtc: string;
  requestId: string;
  actorType: string;
  profileSlug: string | null;
  upstreamSlug: string | null;
  transportType?: TransportType | null;
  toolName: string | null;
  decision: string;
  errorCode: string | null;
  durationMs: number;
  summary: string;
}

export interface AuditFilter {
  upstreamSlug: string;
  profileSlug: string;
  decision: string;
}

export interface AdminEventEnvelope<T = unknown> {
  eventType: string;
  timestampUtc: string;
  data: T;
}

export interface ToastItem {
  id: number;
  tone: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

export interface SecretRevealState {
  title: string;
  subtitle: string;
  secretLabel: string;
  secretValue: string;
  secondaryLabel?: string;
  secondaryValue?: string;
}
