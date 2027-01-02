export type AuthType = 'none' | 'bearer' | 'custom_header';
export type TransportType = 'streamable_http' | 'stdio';
export type ToolPrefixMode = 'none' | 'prefix' | 'auto';
export type HealthState = 'unknown' | 'online' | 'degraded' | 'offline' | 'paused';
export type AuditDecision = 'allow' | 'deny' | 'error';
export type TabId = 'overview' | 'upstreams' | 'profiles' | 'auth' | 'audit' | 'settings';
export type SseStatus = 'disconnected' | 'connecting' | 'connected' | 'reconnecting';
export type AuthGateState = 'checking' | 'unauthenticated' | 'authenticated';

export type SettingSource = 'default' | 'env' | 'db';
export type SettingValueType = 'int' | 'bool' | 'string_array';
export type SettingTier = 'live' | 'sensitive' | 'restart';
export type SettingCategory = 'proxy' | 'auth';
export type SettingValue = number | boolean | string[];

export interface SettingItemDto {
  key: string;
  category: SettingCategory;
  tier: SettingTier;
  value: SettingValue;
  effectiveDefault: SettingValue;
  source: SettingSource;
  valueType: SettingValueType;
  min: number | null;
  max: number | null;
  requiresRestart: boolean;
  pendingRestart: boolean;
  sensitive: boolean;
  readOnly: boolean;
  description: string;
}

export interface ReadOnlySecurityItemDto {
  key: string;
  value: string;
  source: 'default' | 'env' | 'file';
}

export interface SystemRestartResponseDto {
  status: 'restarting';
  restartAfterMs: number;
  previousBootId?: string;
}

export interface SettingsResponseDto {
  settings: SettingItemDto[];
  readOnlySecurity: ReadOnlySecurityItemDto[];
  hasPendingRestart: boolean;
}

export interface UpdateSettingsRequest {
  updates: Record<string, SettingValue>;
  confirmSensitive?: boolean;
}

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

export interface Telemetry24hDto {
  totalCalls: number;
  allowCalls: number;
  denyCalls: number;
  errorCalls: number;
  avgDurationMs: number;
  p95DurationMs: number;
  truncated: boolean;
}

export interface UpstreamStats24hDto {
  calls: number;
  avgDurationMs: number;
  lastDurationMs: number;
}

export interface OverviewDto {
  version: string;
  bootId?: string;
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
  unconfiguredOAuthClientsCount?: number;
  expiringCredentialsCount?: number;
  totalTools: number;
  allowPrivateNetworkUpstreams: boolean;
  activeSessionsCount?: number;
  telemetry24h?: Telemetry24hDto;
  upstreamStats24h?: Record<string, UpstreamStats24hDto>;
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
  destructiveHint?: boolean | null;
  openWorldHint?: boolean | null;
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
  grantTypes: string[];
}

export interface CreateOAuthClientRequest {
  clientName: string;
  redirectUris: string[];
  allowedProfileSlug: string | null;
  confidential: boolean;
  grantTypes?: string[];
}

export interface UpdateOAuthClientRequest {
  clientName: string;
  redirectUris: string[];
  allowedProfileSlug: string | null;
  grantTypes?: string[];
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
  clientId: string | null;
  actorName: string | null;
}

export interface AuditFilter {
  upstreamSlug: string;
  profileSlug: string;
  decision: string;
  search?: string;
}

export interface AuditActorFilter {
  label: string;
  queryValue: string;
  serverSearch: string;
}

export interface LiveAuditCaptureStatusDto {
  allowedByConfig: boolean;
  enabled: boolean;
  expiresUtc: string | null;
  bufferedCount: number;
  maxEntries: number;
  maxBytesPerField: number;
}

export interface SetAuditCaptureRequest {
  enabled: boolean;
  durationMinutes?: number;
}

export interface LiveAuditPayloadDto {
  requestId: string;
  timestampUtc: string;
  upstreamSlug: string | null;
  transportType: TransportType | null;
  toolName: string;
  decision: string;
  errorCode: string | null;
  durationMs: number;
  argsJson: string;
  argsBytes: number;
  argsTruncated: boolean;
  resultJson: string;
  resultBytes: number;
  resultTruncated: boolean;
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
