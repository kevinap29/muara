import type { AuditDecision, AuthType, ToolPrefixMode, TransportType } from './types';

export const PRODUCT_NAME = 'Muara';
export const CSRF_HEADER_NAME = 'X-Muara-CSRF';
export const DEFAULT_PROFILE_SLUG = 'default';

export const RESERVED_PROFILE_SLUGS = new Set<string>(['sse', 'message']);
export const SLUG_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const HEADER_NAME_PATTERN = /^[A-Za-z0-9\-_]{1,64}$/;

export const DEFAULT_DISCOVERY_TIMEOUT_SEC = 5;
export const MAX_DISCOVERY_TIMEOUT_SEC = 60;
export const DEFAULT_CALL_TIMEOUT_SEC = 60;
export const MAX_CALL_TIMEOUT_SEC = 600;

export const AUDIT_PAGE_SIZE = 50;
export const MAX_AUDIT_ITEMS = 200;

export const TAB_IDS: ReadonlyArray<string> = [
  'overview',
  'upstreams',
  'profiles',
  'auth',
  'audit',
  'settings'
];
export const PROFILE_UPSTREAM_CHIP_CAP = 6;
export const DEFAULT_CAPTURE_DURATION_MIN = 15;
export const RELATIVE_TIME_TICK_MS = 30000;

export const SSE_ENDPOINT = '/admin/api/events';
export const SSE_BACKOFF_MS = [2000, 5000, 15000, 30000] as const;
export const SSE_REFRESH_DEBOUNCE_MS = 350;
export const SSE_OAUTH_CLIENTS_REFRESH_DEBOUNCE_MS = 500;
export const SSE_SETTINGS_REFRESH_DEBOUNCE_MS = 400;

export const OAUTH_GRANT_AUTHORIZATION_CODE = 'authorization_code';
export const OAUTH_GRANT_REFRESH_TOKEN = 'refresh_token';

export const MAX_REDIRECT_URI_PATTERNS = 50;
export const MAX_REDIRECT_URI_PATTERN_LENGTH = 256;

export const TRANSPORT_TYPE_OPTIONS: ReadonlyArray<{
  value: TransportType;
  label: string;
  description: string;
}> = [
  {
    value: 'streamable_http',
    label: 'Streamable HTTP',
    description: 'Remote HTTP/HTTPS endpoint'
  },
  {
    value: 'stdio',
    label: 'stdio',
    description: 'Isolated local subprocess'
  }
];

export const AUTH_TYPE_OPTIONS: ReadonlyArray<{ value: AuthType; label: string }> = [
  { value: 'none', label: 'None' },
  { value: 'bearer', label: 'Bearer token' },
  { value: 'custom_header', label: 'Custom header' }
];

export const TOOL_PREFIX_MODE_OPTIONS: ReadonlyArray<{ value: ToolPrefixMode; label: string }> = [
  { value: 'auto', label: 'Auto (on collision)' },
  { value: 'prefix', label: 'Always prefix' },
  { value: 'none', label: 'None' }
];

export const AUDIT_DECISION_OPTIONS: ReadonlyArray<{ value: '' | AuditDecision; label: string }> = [
  { value: '', label: 'All decisions' },
  { value: 'allow', label: 'Allow' },
  { value: 'deny', label: 'Deny' },
  { value: 'error', label: 'Error' }
];
