<script lang="ts">
  import Activity from '@lucide/svelte/icons/activity';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import {
    formatDateTime,
    formatDurationMs,
    formatRelativeTime,
    formatUptime
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';

  const ov = $derived(consoleStore.overview);
  const caps = $derived(consoleStore.capabilities);

  const credentialsCount = $derived(
    ov === null ? '—' : String(ov.activePatsCount + ov.activeOAuthClientsCount)
  );

  const recentAudit = $derived(consoleStore.auditLogs.slice(0, 8));

  function getDecisionDotClasses(decision: string): string {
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

  function getDecisionTextClasses(decision: string): string {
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
</script>

<div class="space-y-5">
  {#if consoleStore.dataError}
    <div
      role="alert"
      class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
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

  <section
    aria-label="Gateway status summary"
    class="grid grid-cols-1 divide-y divide-line rounded-lg border border-line bg-surface lg:grid-cols-[1fr_1.7fr_0.9fr_1.2fr_0.9fr] lg:divide-x lg:divide-y-0"
  >
    <div class="px-4 py-3.5">
      <div class="text-xs font-medium text-ink-dim">Tools</div>
      <div class="mt-1 flex items-baseline gap-2">
        <span class="font-mono text-2xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : ov.totalTools}
        </span>
        <span class="text-xs text-ink-dim">
          {ov === null ? '' : `${ov.upstreamsTotal} upstream${ov.upstreamsTotal === 1 ? '' : 's'}`}
        </span>
      </div>
    </div>

    <div class="px-4 py-3.5">
      <div class="text-xs font-medium text-ink-dim">Upstreams</div>
      <div class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5">
        <span class="inline-flex items-center gap-1.5 font-mono text-2xl font-semibold tracking-tight text-ink tabular-nums">
          <span
            class={[
              'h-2 w-2 rounded-full',
              ov === null
                ? 'bg-zinc-600'
                : ov.upstreamsOffline > 0
                  ? 'bg-rose-400'
                  : ov.upstreamsDegraded > 0
                    ? 'bg-amber-400'
                    : ov.upstreamsOnline > 0
                      ? 'bg-emerald-400'
                      : 'bg-zinc-500'
            ]}
          ></span>
          {ov === null ? '—' : ov.upstreamsOnline}
        </span>
        {#if ov !== null}
          <span class="font-mono text-[11px] text-ink-muted tabular-nums">
            {ov.upstreamsOnline} online · {ov.upstreamsDegraded} degraded · {ov.upstreamsOffline} offline · {ov.upstreamsPaused} paused
          </span>
        {/if}
      </div>
    </div>

    <div class="px-4 py-3.5">
      <div class="text-xs font-medium text-ink-dim">Profiles</div>
      <div class="mt-1 flex items-baseline gap-2">
        <span class="font-mono text-2xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : ov.profilesCount}
        </span>
        <span class="text-xs text-ink-dim">routes</span>
      </div>
    </div>

    <div class="px-4 py-3.5">
      <div class="text-xs font-medium text-ink-dim">Credentials</div>
      <div class="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <span class="font-mono text-2xl font-semibold tracking-tight text-ink tabular-nums">
          {credentialsCount}
        </span>
        {#if ov !== null}
          <span class="font-mono text-[11px] text-ink-dim tabular-nums">
            {ov.activePatsCount} PATs · {ov.activeOAuthClientsCount} OAuth
          </span>
        {/if}
      </div>
    </div>

    <div class="px-4 py-3.5">
      <div class="text-xs font-medium text-ink-dim">Sessions</div>
      <div class="mt-1 flex items-baseline gap-2">
        <span class="font-mono text-2xl font-semibold tracking-tight text-ink tabular-nums">
          {ov === null ? '—' : (ov.activeSessionsCount ?? 0)}
        </span>
        <span class="text-xs text-ink-dim">active</span>
      </div>
    </div>
  </section>

  <section class="grid grid-cols-1 gap-5 lg:grid-cols-5">
    <div class="rounded-lg border border-line bg-surface lg:col-span-2">
      <div class="flex items-center gap-2 border-b border-line px-4 py-3">
        <ShieldCheck class="h-4 w-4 text-accent-bright" />
        <h2 class="text-sm font-semibold text-ink">Gateway Runtime</h2>
      </div>
      <dl class="divide-y divide-line px-4 text-xs">
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">Version</dt>
          <dd class="font-mono text-ink">{ov === null ? '—' : `v${ov.version}`}</dd>
        </div>
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">Uptime</dt>
          <dd class="font-mono text-ink tabular-nums">
            {ov === null ? '—' : formatUptime(ov.uptimeSeconds)}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">Listeners</dt>
          <dd class="font-mono text-ink tabular-nums">
            {ov === null ? '—' : `:${ov.publicPort} public · :${ov.adminPort} admin`}
          </dd>
        </div>
        <div class="space-y-1 py-2.5">
          <dt class="text-ink-dim">Public base URL</dt>
          <dd class="truncate font-mono text-accent-bright" title={ov?.publicBaseUrl ?? ''}>
            {ov === null ? '—' : ov.publicBaseUrl}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">Private-net upstreams</dt>
          <dd>
            {#if ov === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if ov.allowPrivateNetworkUpstreams}
              <span class="inline-flex items-center gap-1.5 font-mono text-amber-300">
                <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>
                Allowed
              </span>
            {:else}
              <span class="inline-flex items-center gap-1.5 font-mono text-emerald-300">
                <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
                Blocked
              </span>
            {/if}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">DCR (RFC 7591)</dt>
          <dd>
            {#if caps === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if caps.enableDynamicClientRegistration}
              <span class="inline-flex items-center gap-1.5 font-mono text-emerald-300">
                <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
                Enabled
              </span>
            {:else}
              <span class="inline-flex items-center gap-1.5 font-mono text-ink-muted">
                <span class="h-1.5 w-1.5 rounded-full bg-zinc-500"></span>
                Disabled
              </span>
            {/if}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3 py-2.5">
          <dt class="text-ink-dim">stdio upstreams</dt>
          <dd>
            {#if caps === null}
              <span class="font-mono text-ink-dim">—</span>
            {:else if caps.allowStdioUpstreams}
              <span class="inline-flex items-center gap-1.5 font-mono text-amber-300">
                <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>
                Enabled
              </span>
            {:else}
              <span class="inline-flex items-center gap-1.5 font-mono text-ink-muted">
                <span class="h-1.5 w-1.5 rounded-full bg-zinc-500"></span>
                Disabled
              </span>
            {/if}
          </dd>
        </div>
      </dl>
    </div>

    <div class="flex flex-col rounded-lg border border-line bg-surface lg:col-span-3">
      <div class="flex items-center justify-between border-b border-line px-4 py-3">
        <div class="flex items-center gap-2">
          <Activity class="h-4 w-4 text-accent-bright" />
          <h2 class="text-sm font-semibold text-ink">Recent Activity</h2>
        </div>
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
            <li class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-4 py-2.5 text-xs">
              <div class="flex min-w-0 flex-1 items-center gap-2.5">
                <span
                  class={['inline-flex w-14 shrink-0 items-center gap-1.5 font-mono text-[11px] capitalize', getDecisionTextClasses(entry.decision)]}
                >
                  <span class={['h-1.5 w-1.5 shrink-0 rounded-full', getDecisionDotClasses(entry.decision)]}></span>
                  {entry.decision}
                </span>
                <span class="truncate text-ink">{entry.summary}</span>
              </div>
              <div class="flex shrink-0 items-center gap-3 font-mono text-[11px] text-ink-dim">
                <span class="max-w-[120px] truncate">{entry.upstreamSlug ?? entry.actorType}</span>
                <span class="tabular-nums">{formatDurationMs(entry.durationMs)}</span>
                <span class="tabular-nums" title={formatDateTime(entry.timestampUtc)}>
                  {formatRelativeTime(entry.timestampUtc)}
                </span>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  </section>
</div>
