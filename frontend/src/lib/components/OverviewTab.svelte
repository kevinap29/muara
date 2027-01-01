<script lang="ts">
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Wrench from '@lucide/svelte/icons/wrench';
  import X from '@lucide/svelte/icons/x';
  import { api } from '../api';
  import {
    copyToClipboard,
    extractErrorMessage,
    formatDateTime,
    formatDurationMs,
    formatRelativeTime,
    formatUptime,
    getDecisionDotClasses,
    getHealthBadgeClasses,
    getHealthDotClasses,
    getHealthLabel,
    getTransportBadgeClasses,
    getTransportLabel,
    isPatExpired,
    pluralize
  } from '../helpers/format';
  import { buildEndpointUrl } from '../helpers/snippets';
  import { consoleStore } from '../state/console.svelte';
  import type { UpstreamDto } from '../types';
  import ToolInspectorDialog from './ToolInspectorDialog.svelte';

  let copiedBaseUrl = $state(false);
  let copyTimer: number | null = null;
  let alertsDismissedKey = $state<string | null>(null);
  let refreshingSlug = $state<string | null>(null);
  let inspectorUpstream = $state.raw<UpstreamDto | null>(null);

  $effect(() => {
    return () => {
      if (copyTimer !== null) {
        window.clearTimeout(copyTimer);
        copyTimer = null;
      }
    };
  });

  const ov = $derived(consoleStore.overview);
  const caps = $derived(consoleStore.capabilities);
  const telemetry = $derived(ov?.telemetry24h ?? null);
  const upstreamStats = $derived(ov?.upstreamStats24h ?? {});
  const upstreamHealthRows = $derived(
    consoleStore.upstreams.map((u) => ({
      upstream: u,
      stat: upstreamStats[u.slug]
    }))
  );

  const recentAudit = $derived(consoleStore.auditLogs.slice(0, 6));

  const mcpEndpointUrl = $derived(
    ov ? buildEndpointUrl(ov.publicBaseUrl, ov.publicPort, '/mcp') : ''
  );

  const credentialsCount = $derived(
    ov === null ? '—' : String(ov.activePatsCount + ov.activeOAuthClientsCount)
  );

  const upstreamSummarySub = $derived.by(() => {
    if (!ov) return '';
    const parts: string[] = [];
    if (ov.upstreamsDegraded > 0) parts.push(`${ov.upstreamsDegraded} degraded`);
    if (ov.upstreamsOffline > 0) parts.push(`${ov.upstreamsOffline} offline`);
    if (ov.upstreamsPaused > 0) parts.push(`${ov.upstreamsPaused} paused`);
    return parts.length > 0 ? parts.join(' · ') : 'all online';
  });

  const upstreamHealthDot = $derived.by(() => {
    if (!ov) return 'bg-zinc-600';
    if (ov.upstreamsOffline > 0) return 'bg-rose-400';
    if (ov.upstreamsDegraded > 0 || ov.upstreamsPaused > 0) return 'bg-amber-400';
    return ov.upstreamsOnline > 0 ? 'bg-emerald-400' : 'bg-zinc-500';
  });

  const runtimeHealthMeta = $derived.by(() => {
    if (!ov) return { label: 'Loading', dot: 'bg-zinc-600', text: 'text-ink-dim' };
    if (ov.upstreamsOffline > 0) return { label: 'Attention', dot: 'bg-rose-400', text: 'text-rose-300' };
    if (ov.upstreamsDegraded > 0) return { label: 'Degraded', dot: 'bg-amber-400', text: 'text-amber-300' };
    return { label: 'Healthy', dot: 'bg-emerald-400', text: 'text-emerald-400' };
  });

  const firstUnconfiguredOAuthClient = $derived(
    consoleStore.oauthClients.find(
      (c) => !c.revokedUtc && !isPatExpired(c.expiresUtc ?? null) && c.redirectUris.length === 0
    ) ?? null
  );

  const alertItems = $derived.by(() => {
    if (!ov) return [];
    const items: Array<{
      id: string;
      message: string;
      actionLabel: string;
      action: () => void;
    }> = [];

    if (ov.upstreamsOffline > 0 || ov.upstreamsDegraded > 0) {
      const parts: string[] = [];
      if (ov.upstreamsOffline > 0) parts.push(`${ov.upstreamsOffline} offline`);
      if (ov.upstreamsDegraded > 0) parts.push(`${ov.upstreamsDegraded} degraded`);
      items.push({
        id: 'upstreams',
        message: `Upstream health needs attention (${parts.join(', ')}).`,
        actionLabel: 'Inspect upstreams',
        action: () => consoleStore.setTab('upstreams')
      });
    }

    const unconfiguredCount = ov.unconfiguredOAuthClientsCount ?? 0;
    if (unconfiguredCount > 0) {
      const clientHint = firstUnconfiguredOAuthClient
        ? ` (${firstUnconfiguredOAuthClient.clientName})`
        : '';
      items.push({
        id: 'oauth',
        message: `${pluralize(unconfiguredCount, 'OAuth client has', 'OAuth clients have')} no redirect URIs configured${clientHint}.`,
        actionLabel: 'Configure',
        action: () => {
          if (firstUnconfiguredOAuthClient && !firstUnconfiguredOAuthClient.isDynamic) {
            consoleStore.openOAuthClientEditor(firstUnconfiguredOAuthClient.clientId);
          } else {
            consoleStore.setTab('auth');
          }
        }
      });
    }

    const expiringCount = ov.expiringCredentialsCount ?? 0;
    if (expiringCount > 0) {
      items.push({
        id: 'expiring',
        message: `${pluralize(expiringCount, 'credential expires', 'credentials expire')} within 7 days.`,
        actionLabel: 'Review auth',
        action: () => consoleStore.setTab('auth')
      });
    }

    return items;
  });

  const alertsKey = $derived(
    ov
      ? `${ov.upstreamsOffline}:${ov.upstreamsDegraded}:${ov.unconfiguredOAuthClientsCount ?? 0}:${ov.expiringCredentialsCount ?? 0}`
      : ''
  );

  const showAlerts = $derived(alertItems.length > 0 && alertsDismissedKey !== alertsKey);

  const issuesCount24h = $derived(
    telemetry ? telemetry.errorCalls + telemetry.denyCalls : 0
  );
  const successRatePct = $derived(
    telemetry && telemetry.totalCalls > 0
      ? (telemetry.allowCalls / telemetry.totalCalls) * 100
      : null
  );
  const barAllowWidth = $derived(
    telemetry && telemetry.totalCalls > 0
      ? Math.max(0, Math.min(100, (telemetry.allowCalls / telemetry.totalCalls) * 100))
      : 0
  );
  const barIssuesWidth = $derived(
    telemetry && telemetry.totalCalls > 0 ? Math.max(0, 100 - barAllowWidth) : 0
  );

  function relativeTime(iso: string | null | undefined): string {
    void consoleStore.relativeTimeTick;
    return formatRelativeTime(iso);
  }

  async function copyMcpUrl(): Promise<void> {
    if (!mcpEndpointUrl) return;
    const ok = await copyToClipboard(mcpEndpointUrl);
    if (!ok) return;
    copiedBaseUrl = true;
    if (copyTimer !== null) window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      copiedBaseUrl = false;
      copyTimer = null;
    }, 1800);
    consoleStore.pushToast('success', 'Copied public MCP endpoint URL.');
  }

  async function quickRefreshUpstream(slug: string): Promise<void> {
    if (refreshingSlug) return;
    refreshingSlug = slug;
    try {
      const result = await api.refreshUpstream(slug);
      await consoleStore.refreshUpstreamsAndProfiles();
      if (result.reachable) {
        consoleStore.pushToast(
          'success',
          `Probed "${slug}": ${pluralize(result.discoveredToolCount, 'tool')} (${result.latencyMs}ms).`
        );
      } else {
        consoleStore.pushToast(
          'warning',
          `"${slug}" unreachable: ${result.message ?? result.errorCode ?? 'connection failed'}.`
        );
      }
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      refreshingSlug = null;
    }
  }
</script>

<div class="space-y-5">
  {#if consoleStore.dataError}
    <div
      role="alert"
      class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
    >
      <span>Failed to load gateway overview: {consoleStore.dataError}</span>
      <button
        type="button"
        onclick={consoleStore.loadAllData}
        class="cursor-pointer rounded-md border border-rose-500/40 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
      >
        Retry
      </button>
    </div>
  {/if}

  <!-- 5-cell status strip with subtle ambient glow -->
  <section
    aria-label="Gateway summary metrics"
    class="muara-ambient-glow grid grid-cols-2 gap-3 rounded-xl border border-line p-3 sm:grid-cols-3 xl:grid-cols-5"
  >
    <div class="flex flex-col justify-between gap-1.5 rounded-xl border border-line bg-surface px-4 py-3.5">
      <span class="text-[11px] font-medium uppercase tracking-wider text-ink-dim">Tools</span>
      <div class="flex items-baseline gap-2">
        <span class="font-mono text-xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : ov.totalTools}
        </span>
      </div>
      <span class="truncate text-xs text-ink-muted">
        {ov === null ? '—' : pluralize(ov.upstreamsTotal, 'upstream')}
      </span>
    </div>

    <div class="flex flex-col justify-between gap-1.5 rounded-xl border border-line bg-surface px-4 py-3.5">
      <span class="text-[11px] font-medium uppercase tracking-wider text-ink-dim">Upstreams</span>
      <div class="flex items-center gap-2">
        <span class={['h-2 w-2 shrink-0 rounded-full', upstreamHealthDot]}></span>
        <span class="font-mono text-xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : `${ov.upstreamsOnline}/${ov.upstreamsTotal}`}
        </span>
      </div>
      <span class="truncate text-xs text-ink-muted">{upstreamSummarySub || '—'}</span>
    </div>

    <div class="flex flex-col justify-between gap-1.5 rounded-xl border border-line bg-surface px-4 py-3.5">
      <span class="text-[11px] font-medium uppercase tracking-wider text-ink-dim">Profiles</span>
      <div class="flex items-baseline gap-2">
        <span class="font-mono text-xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : ov.profilesCount}
        </span>
      </div>
      <span class="truncate text-xs text-ink-muted">
        {ov === null ? '—' : ov.profilesCount === 1 ? 'route' : 'routes'}
      </span>
    </div>

    <div class="flex flex-col justify-between gap-1.5 rounded-xl border border-line bg-surface px-4 py-3.5">
      <span class="text-[11px] font-medium uppercase tracking-wider text-ink-dim">Credentials</span>
      <div class="flex items-baseline gap-2">
        <span class="font-mono text-xl font-semibold tracking-tight text-ink tabular-nums">
          {credentialsCount}
        </span>
      </div>
      <span class="truncate text-xs text-ink-muted">
        {ov === null ? '—' : `${pluralize(ov.activePatsCount, 'PAT')} · ${ov.activeOAuthClientsCount} OAuth`}
      </span>
    </div>

    <div class="col-span-2 flex flex-col justify-between gap-1.5 rounded-xl border border-line bg-surface px-4 py-3.5 sm:col-span-1">
      <span class="text-[11px] font-medium uppercase tracking-wider text-ink-dim">Sessions</span>
      <div class="flex items-center gap-2">
        <span class="h-2 w-2 shrink-0 rounded-full bg-accent-bright"></span>
        <span class="font-mono text-xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : (ov.activeSessionsCount ?? 0)}
        </span>
      </div>
      <span class="truncate text-xs text-ink-muted">active</span>
    </div>
  </section>

  <!-- Conditional Actionable Alerts Strip -->
  {#if showAlerts}
    <div
      role="region"
      aria-label="Actionable gateway alerts"
      class="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5"
    >
      <div class="flex items-start justify-between gap-3">
        <div class="flex flex-1 flex-col gap-2">
          {#each alertItems as item (item.id)}
            <div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div class="flex items-center gap-2.5 text-xs text-amber-200">
                <AlertTriangle class="h-4 w-4 shrink-0 text-amber-400" />
                <span>{item.message}</span>
              </div>
              <button
                type="button"
                onclick={item.action}
                class="inline-flex w-fit cursor-pointer items-center gap-1 rounded-md border border-amber-400/30 bg-amber-400/15 px-2.5 py-1 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-400/25"
              >
                {item.actionLabel}
                <ArrowRight class="h-3.5 w-3.5" />
              </button>
            </div>
          {/each}
        </div>
        <button
          type="button"
          aria-label="Dismiss alerts"
          onclick={() => {
            alertsDismissedKey = alertsKey;
          }}
          class="cursor-pointer rounded p-1 text-amber-300/80 transition-colors hover:bg-amber-500/20 hover:text-amber-100"
        >
          <X class="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  {/if}

  <!-- 24h Request Telemetry Strip -->
  <section
    aria-label="24 hour request telemetry"
    class="flex flex-col justify-between gap-4 rounded-xl border border-line bg-surface px-4 py-3 lg:flex-row lg:items-center"
  >
    <div class="grid flex-1 grid-cols-2 gap-4 sm:grid-cols-4 sm:gap-6">
      <div class="space-y-0.5">
        <div class="text-[11px] text-ink-dim">Calls (24h)</div>
        <div
          class="font-mono text-sm font-semibold text-ink tabular-nums"
          title={telemetry?.truncated ? 'Scan capped at the latest 5,000 audit entries.' : undefined}
        >
          {telemetry === null ? '—' : `${telemetry.totalCalls}${telemetry.truncated ? '+' : ''}`}
        </div>
      </div>
      <div class="space-y-0.5">
        <div class="text-[11px] text-ink-dim">Success rate</div>
        <div class="font-mono text-sm font-semibold text-emerald-400 tabular-nums">
          {successRatePct === null ? '—' : `${successRatePct.toFixed(1)}%`}
        </div>
      </div>
      <div class="space-y-0.5">
        <div class="text-[11px] text-ink-dim">Errors / Denied</div>
        <div
          class={[
            'font-mono text-sm font-semibold tabular-nums',
            issuesCount24h > 0 ? 'text-amber-400' : 'text-ink-muted'
          ]}
        >
          {telemetry === null ? '—' : issuesCount24h}
        </div>
      </div>
      <div class="space-y-0.5">
        <div class="text-[11px] text-ink-dim">Avg / p95 latency</div>
        <div class="font-mono text-sm font-semibold text-ink tabular-nums">
          {telemetry === null || telemetry.totalCalls === 0
            ? '—'
            : `${formatDurationMs(telemetry.avgDurationMs)} / ${formatDurationMs(telemetry.p95DurationMs)}`}
        </div>
      </div>
    </div>

    <div class="shrink-0 space-y-1.5 lg:w-56">
      <div class="flex items-center justify-between text-[11px] text-ink-dim">
        <span>Allow vs Deny / Error</span>
        <span class="font-mono text-ink-muted tabular-nums">
          {telemetry === null ? '—' : `${telemetry.allowCalls} / ${issuesCount24h}`}
        </span>
      </div>
      <svg
        viewBox="0 0 100 4"
        preserveAspectRatio="none"
        class="h-2 w-full overflow-hidden rounded-full border border-line bg-surface-elevated"
        role="img"
        aria-label={telemetry === null
          ? 'No telemetry available'
          : `${telemetry.allowCalls} allowed, ${issuesCount24h} denied or errored`}
      >
        {#if telemetry && telemetry.totalCalls > 0}
          <rect x="0" y="0" width={barAllowWidth} height="4" class="fill-emerald-500/85" />
          <rect x={barAllowWidth} y="0" width={barIssuesWidth} height="4" class="fill-rose-500/85" />
        {/if}
      </svg>
    </div>
  </section>

  <!-- Main 2-col Grid: Gateway Runtime + Recent Activity -->
  <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
    <section class="flex flex-col rounded-xl border border-line bg-surface">
      <div class="flex items-center justify-between border-b border-line px-4 py-3">
        <h2 class="text-sm font-semibold text-ink">Gateway Runtime</h2>
        <span class={['inline-flex items-center gap-1.5 font-mono text-[11px]', runtimeHealthMeta.text]}>
          <span class={['h-1.5 w-1.5 rounded-full', runtimeHealthMeta.dot]}></span>
          {runtimeHealthMeta.label}
        </span>
      </div>
      <dl class="divide-y divide-line px-4 text-xs">
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">Version</dt>
          <dd class="font-mono text-ink">{ov === null ? '—' : `v${ov.version}`}</dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">Uptime</dt>
          <dd class="font-mono text-ink tabular-nums">
            {ov === null ? '—' : formatUptime(ov.uptimeSeconds)}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">Listeners</dt>
          <dd class="font-mono text-ink-muted tabular-nums">
            {ov === null ? '—' : `:${ov.publicPort} public · :${ov.adminPort} admin`}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">Public MCP URL</dt>
          <dd class="flex min-w-0 items-center gap-1.5">
            <code class="truncate font-mono text-accent-bright" title={mcpEndpointUrl}>
              {mcpEndpointUrl || '—'}
            </code>
            <button
              type="button"
              disabled={!mcpEndpointUrl}
              onclick={copyMcpUrl}
              aria-label="Copy public MCP endpoint URL"
              title="Copy public /mcp URL"
              class="shrink-0 cursor-pointer rounded border border-line p-1 text-ink-muted transition-colors hover:bg-surface-elevated hover:text-ink disabled:opacity-40"
            >
              {#if copiedBaseUrl}
                <Check class="h-3 w-3 text-emerald-400" />
              {:else}
                <Copy class="h-3 w-3" />
              {/if}
            </button>
          </dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">Private-net upstreams</dt>
          <dd>
            {#if ov === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if ov.allowPrivateNetworkUpstreams}
              <span class="inline-flex items-center rounded border border-sky-500/25 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-accent-bright">
                Allowed
              </span>
            {:else}
              <span class="inline-flex items-center rounded border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                Blocked
              </span>
            {/if}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">DCR (RFC 7591)</dt>
          <dd>
            {#if caps === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if caps.enableDynamicClientRegistration}
              <span class="inline-flex items-center rounded border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                Enabled
              </span>
            {:else}
              <span class="inline-flex items-center rounded border border-line bg-surface-elevated px-2 py-0.5 text-[11px] font-medium text-ink-muted">
                Disabled
              </span>
            {/if}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-2.5">
          <dt class="shrink-0 text-ink-dim">stdio upstreams</dt>
          <dd>
            {#if caps === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if caps.allowStdioUpstreams}
              <span class="inline-flex items-center rounded border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                Enabled
              </span>
            {:else}
              <span class="inline-flex items-center rounded border border-line bg-surface-elevated px-2 py-0.5 text-[11px] font-medium text-ink-muted">
                Disabled
              </span>
            {/if}
          </dd>
        </div>
      </dl>
    </section>

    <section class="flex flex-col rounded-xl border border-line bg-surface">
      <div class="flex items-center justify-between border-b border-line px-4 py-3">
        <h2 class="text-sm font-semibold text-ink">Recent Activity</h2>
        <button
          type="button"
          onclick={() => consoleStore.setTab('audit')}
          class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent-bright hover:underline"
        >
          View all
          <ArrowRight class="h-3.5 w-3.5" />
        </button>
      </div>

      {#if consoleStore.loadingAudit && recentAudit.length === 0}
        <div class="flex flex-1 items-center justify-center px-4 py-10 text-sm text-ink-dim">
          Loading recent audit events...
        </div>
      {:else if recentAudit.length === 0}
        <div class="flex flex-1 items-center justify-center px-4 py-10 text-sm text-ink-dim">
          No audit events recorded yet.
        </div>
      {:else}
        <ul class="divide-y divide-line">
          {#each recentAudit as entry (entry.id)}
            <li class="flex items-center justify-between gap-3 px-4 py-2.5 transition-colors hover:bg-surface-elevated/60">
              <div class="flex min-w-0 items-center gap-2.5">
                <span
                  class={['h-2 w-2 shrink-0 rounded-full', getDecisionDotClasses(entry.decision)]}
                  title={entry.decision}
                ></span>
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span class="font-mono text-xs font-medium text-ink">
                      {entry.upstreamSlug ?? entry.actorType}
                    </span>
                    {#if entry.toolName}
                      <span class="text-[11px] text-ink-dim">·</span>
                      <code
                        class="truncate font-mono text-[11px] text-accent-bright"
                        title={entry.toolName}
                      >
                        {entry.toolName}
                      </code>
                    {/if}
                  </div>
                  <p class="truncate text-xs text-ink-muted" title={entry.summary}>
                    {entry.summary}
                  </p>
                </div>
              </div>
              <div class="shrink-0 space-y-0.5 text-right">
                <div class="font-mono text-xs text-ink tabular-nums">
                  {formatDurationMs(entry.durationMs)}
                </div>
                <div
                  class="cursor-help text-[11px] text-ink-dim tabular-nums"
                  title={formatDateTime(entry.timestampUtc)}
                >
                  {relativeTime(entry.timestampUtc)}
                </div>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  </div>

  <!-- Full-width Compact Upstream Health Table -->
  <section class="overflow-hidden rounded-xl border border-line bg-surface">
    <div class="flex items-center justify-between border-b border-line px-4 py-3">
      <div class="flex items-center gap-2">
        <h2 class="text-sm font-semibold text-ink">Upstream Health</h2>
        {#if ov !== null}
          <span class="font-mono text-xs text-ink-dim tabular-nums">
            {ov.upstreamsOnline}/{ov.upstreamsTotal} ready
          </span>
        {/if}
      </div>
      <button
        type="button"
        onclick={() => consoleStore.setTab('upstreams')}
        class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent-bright hover:underline"
      >
        Manage upstreams
        <ArrowRight class="h-3.5 w-3.5" />
      </button>
    </div>

    {#if consoleStore.upstreams.length === 0}
      <div class="px-4 py-10 text-center text-sm text-ink-dim">No upstreams configured yet.</div>
    {:else}
      <div class="muara-scroll overflow-x-auto">
        <table class="w-full min-w-[720px] border-collapse text-left text-xs">
          <thead class="border-b border-line bg-surface-elevated text-[11px] uppercase tracking-wider text-ink-dim">
            <tr>
              <th class="px-4 py-2.5 font-medium">Upstream</th>
              <th class="px-4 py-2.5 font-medium">Status</th>
              <th class="px-4 py-2.5 font-medium">Transport</th>
              <th class="px-4 py-2.5 font-medium">Tools</th>
              <th class="px-4 py-2.5 font-medium">24h Avg / Last</th>
              <th class="px-4 py-2.5 font-medium" title="Last probed / checked (UTC)">Checked</th>
              <th class="px-4 py-2.5 text-right font-medium">Probe</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each upstreamHealthRows as { upstream: u, stat } (u.id)}
              <tr class="transition-colors hover:bg-surface-elevated/60">
                <td class="px-4 py-2.5">
                  <div class="font-medium text-ink">{u.displayName}</div>
                  <div class="font-mono text-[11px] text-ink-dim">{u.slug}</div>
                </td>
                <td class="px-4 py-2.5">
                  <span
                    class={['inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium', getHealthBadgeClasses(u.healthState)]}
                  >
                    <span class={['h-1.5 w-1.5 rounded-full', getHealthDotClasses(u.healthState)]}></span>
                    {getHealthLabel(u.healthState)}
                  </span>
                </td>
                <td class="px-4 py-2.5">
                  <span
                    class={['inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium', getTransportBadgeClasses(u.transportType)]}
                  >
                    {getTransportLabel(u.transportType)}
                  </span>
                </td>
                <td class="px-4 py-2.5">
                  <button
                    type="button"
                    onclick={() => {
                      inspectorUpstream = u;
                    }}
                    aria-label={`Inspect ${pluralize(u.discoveredToolCount, 'tool')} for ${u.displayName}`}
                    class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-surface-elevated px-2 py-0.5 font-mono text-xs text-accent-bright tabular-nums transition-colors hover:border-accent/40 hover:bg-accent/10"
                  >
                    <span>{u.discoveredToolCount}</span>
                    <Wrench class="h-3 w-3" />
                  </button>
                </td>
                <td class="px-4 py-2.5 font-mono text-ink-muted tabular-nums">
                  {stat
                    ? `${formatDurationMs(stat.avgDurationMs)} / ${formatDurationMs(stat.lastDurationMs)}`
                    : '— / —'}
                </td>
                <td class="px-4 py-2.5 text-ink-dim">
                  <span
                    class="cursor-help"
                    title={`Last probed / checked: ${formatDateTime(u.lastCheckedUtc)}`}
                  >
                    {relativeTime(u.lastCheckedUtc)}
                  </span>
                </td>
                <td class="px-4 py-2.5 text-right">
                  <button
                    type="button"
                    disabled={refreshingSlug === u.slug}
                    onclick={() => quickRefreshUpstream(u.slug)}
                    aria-label={`Refresh ${u.displayName}`}
                    title="Probe upstream"
                    class="cursor-pointer rounded-md border border-transparent p-1.5 text-ink-muted transition-colors hover:border-line hover:bg-surface-elevated hover:text-ink disabled:opacity-50"
                  >
                    <RefreshCw class={['h-3.5 w-3.5', refreshingSlug === u.slug && 'animate-spin']} />
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
</div>

<ToolInspectorDialog
  upstream={inspectorUpstream}
  onClose={() => {
    inspectorUpstream = null;
  }}
/>
