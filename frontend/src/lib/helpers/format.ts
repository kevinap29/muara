import { ApiError } from '../api';
import { HEADER_NAME_PATTERN, RESERVED_PROFILE_SLUGS, SLUG_PATTERN } from '../constants';
import type { HealthState, TransportType } from '../types';

export function formatUptime(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;

  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const timeMs = Date.parse(iso);
  if (Number.isNaN(timeMs)) return 'Unknown';

  const diffSec = Math.floor((Date.now() - timeMs) / 1000);
  if (diffSec < 0) {
    const ahead = Math.abs(diffSec);
    if (ahead < 60) return `in ${ahead}s`;
    if (ahead < 3600) return `in ${Math.floor(ahead / 60)}m`;
    if (ahead < 86400) return `in ${Math.floor(ahead / 3600)}h`;
    return `in ${Math.floor(ahead / 86400)}d`;
  }

  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.round(ms)}ms`;
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return count === 1 ? `${count} ${singular}` : `${count} ${plural ?? `${singular}s`}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function formatJsonPreview(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function getHealthBadgeClasses(state: HealthState | string): string {
  switch (state) {
    case 'online':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    case 'degraded':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-300';
    case 'offline':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-300';
    case 'paused':
      return 'border-zinc-700 bg-zinc-800/80 text-zinc-400';
    default:
      return 'border-sky-500/30 bg-sky-500/10 text-sky-300';
  }
}

export function getHealthDotClasses(state: HealthState | string): string {
  switch (state) {
    case 'online':
      return 'bg-emerald-400';
    case 'degraded':
      return 'bg-amber-400';
    case 'offline':
      return 'bg-rose-400';
    case 'paused':
      return 'bg-zinc-500';
    default:
      return 'bg-sky-400';
  }
}

export function getHealthLabel(state: HealthState | string): string {
  switch (state) {
    case 'online':
      return 'Online';
    case 'degraded':
      return 'Degraded';
    case 'offline':
      return 'Offline';
    case 'paused':
      return 'Paused';
    default:
      return 'Unknown';
  }
}

export function getTransportLabel(transportType: TransportType | string | null | undefined): string {
  return transportType === 'stdio' ? 'stdio' : 'HTTP';
}

export function getTransportBadgeClasses(
  transportType: TransportType | string | null | undefined
): string {
  return transportType === 'stdio'
    ? 'border-violet-500/30 bg-violet-500/10 text-violet-300'
    : 'border-sky-500/30 bg-sky-500/10 text-sky-300';
}

export function getDecisionBadgeClasses(decision: string): string {
  switch (decision) {
    case 'allow':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    case 'deny':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-300';
    case 'error':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-300';
    default:
      return 'border-zinc-700 bg-zinc-800/70 text-zinc-300';
  }
}

export function getDecisionDotClasses(decision: string): string {
  switch (decision) {
    case 'allow':
      return 'bg-emerald-400';
    case 'deny':
      return 'bg-amber-400';
    case 'error':
      return 'bg-rose-400';
    default:
      return 'bg-zinc-500';
  }
}

export function getDecisionTextClasses(decision: string): string {
  switch (decision) {
    case 'allow':
      return 'text-emerald-300';
    case 'deny':
      return 'text-amber-300';
    case 'error':
      return 'text-rose-300';
    default:
      return 'text-zinc-400';
  }
}

export function extractErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.validationErrors) {
      const details = Object.values(err.validationErrors).flat().filter(Boolean);
      if (details.length > 0) {
        return details[0];
      }
    }
    return err.message;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return 'Unexpected error occurred.';
}

export function extractFieldErrors(err: unknown): Record<string, string> {
  if (!(err instanceof ApiError) || !err.validationErrors) {
    return {};
  }
  const map: Record<string, string> = {};
  for (const [key, messages] of Object.entries(err.validationErrors)) {
    const first = messages.find((m) => m.trim().length > 0);
    if (first) {
      map[key.toLowerCase()] = first;
    }
  }
  return map;
}

export function isValidSlug(value: string): boolean {
  return SLUG_PATTERN.test(value.trim());
}

export function isReservedSlug(value: string): boolean {
  return RESERVED_PROFILE_SLUGS.has(value.trim().toLowerCase());
}

export function isValidHeaderName(value: string): boolean {
  return HEADER_NAME_PATTERN.test(value.trim());
}

export function isSameOriginUrl(urlA: string, urlB: string): boolean {
  try {
    const a = new URL(urlA);
    const b = new URL(urlB);
    return a.origin.toLowerCase() === b.origin.toLowerCase();
  } catch {
    return false;
  }
}

export function isPatExpired(expiresUtc: string | null): boolean {
  if (!expiresUtc) return false;
  const ms = Date.parse(expiresUtc);
  return !Number.isNaN(ms) && ms <= Date.now();
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below when Clipboard API is blocked by browser context.
  }

  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', 'true');
    textarea.className = 'fixed -top-full left-0 opacity-0 pointer-events-none';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}
