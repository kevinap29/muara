import { MAX_REDIRECT_URI_PATTERNS, MAX_REDIRECT_URI_PATTERN_LENGTH } from '../constants';
import type { SettingItemDto, SettingValue } from '../types';

export interface SettingPresentationMeta {
  label: string;
  unit: string;
}

const SETTING_META: Readonly<Record<string, SettingPresentationMeta>> = {
  'Proxy.HealthProbeIntervalSeconds': { label: 'Health Probe Interval', unit: 'seconds' },
  'Proxy.CircuitBreakerFailureThreshold': {
    label: 'Circuit Breaker Failure Threshold',
    unit: 'failures'
  },
  'Proxy.CircuitBreakerCooldownSeconds': { label: 'Circuit Breaker Cooldown', unit: 'seconds' },
  'Proxy.StdioShutdownTimeoutSeconds': { label: 'Stdio Shutdown Timeout', unit: 'seconds' },
  'Auth.AccessTokenTtlMinutes': { label: 'Access Token TTL', unit: 'minutes' },
  'Auth.RefreshTokenTtlDays': { label: 'Refresh Token TTL', unit: 'days' },
  'Auth.AdminSessionTtlHours': { label: 'Admin Session TTL', unit: 'hours' },
  'Auth.EnableDynamicClientRegistration': {
    label: 'Enable Dynamic Client Registration',
    unit: ''
  },
  'Auth.MaxDynamicOAuthClients': { label: 'Max Dynamic OAuth Clients', unit: 'clients' },
  'Auth.DynamicClientTtlDays': { label: 'Dynamic Client TTL', unit: 'days' },
  'Auth.DcrRateLimitPerMinute': { label: 'DCR Rate Limit', unit: 'req/min' },
  'Auth.AllowedRedirectUriPatterns': {
    label: 'Allowed Redirect URI Patterns',
    unit: 'patterns'
  },
  'Proxy.SessionIdleMinutes': { label: 'Session Idle Timeout', unit: 'minutes' },
  'Proxy.MaxIdleSessionCount': { label: 'Max Idle Session Count', unit: 'sessions' }
};

const READONLY_CRYPTO_NOTES: Readonly<Record<string, string>> = {
  'Security.MasterKey': 'AES-256-GCM',
  'Security.OwnerPassphraseHash': 'PBKDF2-HMAC-SHA256'
};

const DOMAIN_LABEL_CHAIN_PATTERN =
  /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export function getSettingMeta(key: string): SettingPresentationMeta {
  const known = SETTING_META[key];
  if (known) return known;
  const segment = key.includes('.') ? key.slice(key.indexOf('.') + 1) : key;
  const spaced = segment.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  return { label: spaced || key, unit: '' };
}

export function getReadOnlyCryptoNote(key: string): string | null {
  return READONLY_CRYPTO_NOTES[key] ?? null;
}

export function isReadOnlyPresenceKey(key: string): boolean {
  return key in READONLY_CRYPTO_NOTES;
}

export function getReadOnlyGroup(key: string): string {
  const dot = key.indexOf('.');
  return dot > 0 ? key.slice(0, dot) : 'General';
}

export function cloneSettingValue(value: SettingValue): SettingValue {
  return Array.isArray(value) ? value.slice() : value;
}

export function areSettingValuesEqual(a: SettingValue, b: SettingValue): boolean {
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, idx) => v === b[idx]);
  }
  return a === b;
}

export function formatSettingValueSummary(value: SettingValue): string {
  if (Array.isArray(value)) {
    return `${value.length} pattern(s)`;
  }
  return String(value);
}

export function parseIntegerDraft(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function validateIntegerSetting(item: SettingItemDto, rawText: string): string | null {
  const meta = getSettingMeta(item.key);
  const parsed = parseIntegerDraft(rawText);
  if (parsed === null) {
    if (item.min !== null && item.max !== null) {
      return `Enter a whole number between ${item.min} and ${item.max}.`;
    }
    return 'Enter a whole number.';
  }

  if ((item.min !== null && parsed < item.min) || (item.max !== null && parsed > item.max)) {
    const unitSuffix = meta.unit ? ` ${meta.unit}` : '';
    return `Must be between ${item.min} and ${item.max}${unitSuffix}.`;
  }

  return null;
}

function hasControlOrBackslash(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || input[i] === '\\') {
      return true;
    }
  }
  return false;
}

function extractHostAndPort(authority: string): { host: string; port: string } | null {
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx <= 1) return null;
    const host = authority.slice(0, closeIdx + 1);
    if (closeIdx === authority.length - 1) {
      return { host, port: '' };
    }
    if (authority[closeIdx + 1] !== ':') return null;
    const port = authority.slice(closeIdx + 2);
    return port.length > 0 ? { host, port } : null;
  }

  const colonIdx = authority.lastIndexOf(':');
  if (colonIdx < 0) {
    return authority.length > 0 ? { host: authority, port: '' } : null;
  }
  if (authority.indexOf(':') !== colonIdx) {
    return null;
  }

  const host = authority.slice(0, colonIdx);
  const port = authority.slice(colonIdx + 1);
  return host.length > 0 && port.length > 0 ? { host, port } : null;
}

function isValidHostPattern(rawHost: string): boolean {
  const host = rawHost.trim();
  if (!host || host === '*') return false;

  if (host.startsWith('[') && host.endsWith(']') && host.length > 2) {
    const literal = host.slice(1, -1);
    return !literal.includes('*') && literal.includes(':') && /^[0-9a-fA-F:.]+$/.test(literal);
  }

  if (host.startsWith('*.')) {
    const suffix = host.slice(2);
    return suffix.includes('.') && !suffix.includes('*') && DOMAIN_LABEL_CHAIN_PATTERN.test(suffix);
  }

  if (host.includes('*')) return false;
  return DOMAIN_LABEL_CHAIN_PATTERN.test(host.replace(/\.+$/, ''));
}

function isValidPortPattern(port: string): boolean {
  if (!port || port === '*') return true;
  if (!/^\d+$/.test(port)) return false;
  const parsed = Number.parseInt(port, 10);
  return parsed >= 1 && parsed <= 65535;
}

export function validateRedirectUriPattern(rawPattern: string): string | null {
  if (!rawPattern || rawPattern.trim().length === 0) {
    return 'Redirect URI pattern cannot be empty.';
  }

  if (hasControlOrBackslash(rawPattern)) {
    return 'Redirect URI pattern contains invalid control characters or backslashes.';
  }

  const pattern = rawPattern.trim();
  if (pattern.length > MAX_REDIRECT_URI_PATTERN_LENGTH) {
    return `Redirect URI pattern cannot exceed ${MAX_REDIRECT_URI_PATTERN_LENGTH} characters.`;
  }

  if (pattern === '*') {
    return 'Bare wildcard "*" is rejected. Specify an explicit http:// or https:// origin.';
  }

  const schemeSep = pattern.indexOf('://');
  if (schemeSep <= 0) {
    return 'Redirect URI pattern must start with http:// or https:// without wildcard schemes.';
  }

  const scheme = pattern.slice(0, schemeSep).toLowerCase();
  if (scheme.includes('*') || (scheme !== 'http' && scheme !== 'https')) {
    return 'Redirect URI pattern must use http:// or https:// without wildcard schemes.';
  }

  const remainder = pattern.slice(schemeSep + 3);
  const slashIdx = remainder.indexOf('/');
  const authority = slashIdx >= 0 ? remainder.slice(0, slashIdx) : remainder;
  const pathPattern = slashIdx >= 0 ? remainder.slice(slashIdx) : '/';

  if (
    !authority ||
    authority.includes('@') ||
    authority.includes('?') ||
    authority.includes('#') ||
    pathPattern.includes('?') ||
    pathPattern.includes('#')
  ) {
    return 'Redirect URI pattern contains unsupported userinfo, query, or fragment components.';
  }

  const parsedAuthority = extractHostAndPort(authority);
  if (!parsedAuthority) {
    return 'Redirect URI pattern authority is invalid.';
  }

  if (!isValidHostPattern(parsedAuthority.host)) {
    return 'Redirect URI pattern host cannot be empty or a bare wildcard.';
  }

  if (!isValidPortPattern(parsedAuthority.port)) {
    return 'Redirect URI pattern port must be "*" or between 1 and 65535.';
  }

  return null;
}

export function validateRedirectUriPatterns(patterns: readonly string[]): string | null {
  if (patterns.length === 0) {
    return 'Keep at least one valid http:// or https:// redirect URI pattern.';
  }
  if (patterns.length > MAX_REDIRECT_URI_PATTERNS) {
    return `AllowedRedirectUriPatterns cannot exceed ${MAX_REDIRECT_URI_PATTERNS} patterns.`;
  }
  for (const pat of patterns) {
    const err = validateRedirectUriPattern(pat);
    if (err) return err;
  }
  return null;
}
