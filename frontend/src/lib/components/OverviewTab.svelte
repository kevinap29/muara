<script lang="ts">
  import Activity from '@lucide/svelte/icons/activity';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Layers from '@lucide/svelte/icons/layers';
  import Server from '@lucide/svelte/icons/server';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Wrench from '@lucide/svelte/icons/wrench';
  import {
    formatDurationMs,
    formatRelativeTime,
    formatUptime,
    getDecisionBadgeClasses
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';

  const ov = $derived(consoleStore.overview);

  const credentialsCount = $derived(
    ov === null ? '...' : String(ov.activePatsCount + ov.activeOAuthClientsCount)
  );

  const recentAudit = $derived(consoleStore.auditLogs.slice(0, 5));

  const healthRows = $derived([
    { label: 'Online', value: ov === null ? '...' : String(ov.upstreamsOnline), dot: 'bg-emerald-400', text: 'text-emerald-300' },
    { label: 'Degraded', value: ov === null ? '...' : String(ov.upstreamsDegraded), dot: 'bg-amber-400', text: 'text-amber-300' },
    { label: 'Offline', value: ov === null ? '...' : String(ov.upstreamsOffline), dot: 'bg-rose-400', text: 'text-rose-300' },
    { label: 'Paused', value: ov === null ? '...' : String(ov.upstreamsPaused), dot: 'bg-zinc-500', text: 'text-zinc-400' }
  ]);
</script>

<div class="space-y-6">
  {#if consoleStore.dataError}
    <div
      role="alert"
      class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
    >
      <span>Failed to load gateway overview: {consoleStore.dataError}</span>
      <button
        type="button"
        onclick={consoleStore.loadAllData}
        class="cursor-pointer rounded-lg border border-rose-500/40 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
      >
        Retry
      </button>
    </div>
  {/if}

  <section aria-label="Key gateway metrics" class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
    <div class="rounded-xl border border-line bg-surface p-5">
      <div class="flex items-center justify-between">
        <span class="text-xs font-medium uppercase tracking-wider text-ink-dim">Discovered Tools</span>
        <Wrench class="h-4 w-4 text-accent-bright" />
      </div>
      <p class="mt-3 text-3xl font-semibold tracking-tight text-ink tabular-nums">
        {ov === null ? '...' : ov.totalTools}
      </p>
      <p class="mt-1 text-xs text-ink-muted">
        {ov === null ? '...' : `Across ${ov.upstreamsTotal} configured upstream${ov.upstreamsTotal === 1 ? '' : 's'}`}
      </p>
    </div>

    <div class="rounded-xl border border-line bg-surface p-5">
      <div class="flex items-center justify-between">
        <span class="text-xs font-medium uppercase tracking-wider text-ink-dim">Upstreams Online</span>
        <Server class="h-4 w-4 text-emerald-400" />
      </div>
      <p class="mt-3 text-3xl font-semibold tracking-tight text-ink tabular-nums">
        {ov === null ? '...' : ov.upstreamsOnline}
      </p>
      <p class="mt-1 text-xs text-ink-muted">
        {ov === null ? '...' : `${ov.upstreamsDegraded} degraded · ${ov.upstreamsOffline} offline`}
      </p>
    </div>

    <div class="rounded-xl border border-line bg-surface p-5">
      <div class="flex items-center justify-between">
        <span class="text-xs font-medium uppercase tracking-wider text-ink-dim">Virtual Profiles</span>
        <Layers class="h-4 w-4 text-sky-400" />
      </div>
      <p class="mt-3 text-3xl font-semibold tracking-tight text-ink tabular-nums">
        {ov === null ? '...' : ov.profilesCount}
      </p>
      <p class="mt-1 text-xs text-ink-muted">Isolated route scopes on public port</p>
    </div>

    <div class="rounded-xl border border-line bg-surface p-5">
      <div class="flex items-center justify-between">
        <span class="text-xs font-medium uppercase tracking-wider text-ink-dim">Active Credentials</span>
        <KeyRound class="h-4 w-4 text-accent-bright" />
      </div>
      <p class="mt-3 text-3xl font-semibold tracking-tight text-ink tabular-nums">
        {credentialsCount}
      </p>
      <p class="mt-1 text-xs text-ink-muted">
        {ov === null ? '...' : `${ov.activePatsCount} PATs · ${ov.activeOAuthClientsCount} OAuth clients`}
      </p>
    </div>
  </section>

  <section class="grid grid-cols-1 gap-6 lg:grid-cols-3">
    <div class="rounded-xl border border-line bg-surface p-5 lg:col-span-2">
      <div class="flex items-center justify-between gap-2">
        <h2 class="text-sm font-semibold text-ink">Upstream Health Breakdown</h2>
        <button
          type="button"
          onclick={() => consoleStore.setTab('upstreams')}
          class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent-bright hover:underline"
        >
          Manage upstreams
          <ArrowRight class="h-3.5 w-3.5" />
        </button>
      </div>

      <div class="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        {#each healthRows as row (row.label)}
          <div class="rounded-lg border border-line bg-canvas p-3.5">
            <div class="flex items-center gap-2 text-xs text-ink-muted">
              <span class={['h-2 w-2 rounded-full', row.dot]}></span>
              {row.label}
            </div>
            <p class={['mt-2 text-2xl font-semibold tabular-nums', row.text]}>{row.value}</p>
          </div>
        {/each}
      </div>

      <div class="mt-5 flex flex-wrap gap-2.5 border-t border-line pt-4">
        <button
          type="button"
          onclick={() => consoleStore.setTab('upstreams')}
          class="cursor-pointer rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-accent-bright"
        >
          Configure Upstreams
        </button>
        <button
          type="button"
          onclick={() => consoleStore.setTab('profiles')}
          class="cursor-pointer rounded-lg border border-line bg-canvas px-3.5 py-2 text-xs font-medium text-ink transition-colors hover:border-line-strong"
        >
          Manage Profiles
        </button>
        <button
          type="button"
          onclick={() => consoleStore.setTab('auth')}
          class="cursor-pointer rounded-lg border border-line bg-canvas px-3.5 py-2 text-xs font-medium text-ink transition-colors hover:border-line-strong"
        >
          Issue PAT / OAuth Client
        </button>
        <button
          type="button"
          onclick={() => consoleStore.setTab('audit')}
          class="cursor-pointer rounded-lg border border-line bg-canvas px-3.5 py-2 text-xs font-medium text-ink transition-colors hover:border-line-strong"
        >
          Inspect Live Audit
        </button>
      </div>
    </div>

    <div class="rounded-xl border border-line bg-surface p-5">
      <div class="flex items-center gap-2">
        <ShieldCheck class="h-4 w-4 text-accent-bright" />
        <h2 class="text-sm font-semibold text-ink">Gateway Runtime</h2>
      </div>
      <dl class="mt-4 space-y-3 text-xs">
        <div class="flex items-center justify-between gap-3 border-b border-line pb-2.5">
          <dt class="text-ink-dim">Version</dt>
          <dd class="font-mono text-ink">{ov === null ? '...' : `v${ov.version}`}</dd>
        </div>
        <div class="flex items-center justify-between gap-3 border-b border-line pb-2.5">
          <dt class="text-ink-dim">Uptime</dt>
          <dd class="font-mono text-ink tabular-nums">
            {ov === null ? '...' : formatUptime(ov.uptimeSeconds)}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3 border-b border-line pb-2.5">
          <dt class="text-ink-dim">Public listener</dt>
          <dd class="font-mono text-ink tabular-nums">{ov === null ? '...' : `:${ov.publicPort}`}</dd>
        </div>
        <div class="flex items-center justify-between gap-3 border-b border-line pb-2.5">
          <dt class="text-ink-dim">Admin listener</dt>
          <dd class="font-mono text-ink tabular-nums">{ov === null ? '...' : `:${ov.adminPort}`}</dd>
        </div>
        <div class="space-y-1 border-b border-line pb-2.5">
          <dt class="text-ink-dim">Public base URL</dt>
          <dd class="truncate font-mono text-accent-bright" title={ov?.publicBaseUrl ?? ''}>
            {ov === null ? '...' : ov.publicBaseUrl}
          </dd>
        </div>
        <div class="flex items-center justify-between gap-3">
          <dt class="text-ink-dim">Private-net upstreams</dt>
          <dd>
            {#if ov === null}
              <span class="font-mono text-ink">...</span>
            {:else if ov.allowPrivateNetworkUpstreams}
              <span class="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-medium text-amber-300">
                Allowed
              </span>
            {:else}
              <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-medium text-emerald-300">
                Blocked
              </span>
            {/if}
          </dd>
        </div>
      </dl>
    </div>
  </section>

  <section class="rounded-xl border border-line bg-surface">
    <div class="flex items-center justify-between border-b border-line px-5 py-4">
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
      <div class="px-5 py-8 text-center text-sm text-ink-dim">Loading recent audit events...</div>
    {:else if recentAudit.length === 0}
      <div class="px-5 py-8 text-center text-sm text-ink-dim">No audit events recorded yet.</div>
    {:else}
      <ul class="divide-y divide-line">
        {#each recentAudit as entry (entry.id)}
          <li class="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
            <div class="flex min-w-0 flex-1 items-center gap-3">
              <span
                class={['inline-flex shrink-0 rounded-full border px-2 py-0.5 font-medium capitalize', getDecisionBadgeClasses(entry.decision)]}
              >
                {entry.decision}
              </span>
              <span class="truncate text-ink">{entry.summary}</span>
            </div>
            <div class="flex shrink-0 items-center gap-4 font-mono text-[11px] text-ink-dim">
              <span>{entry.upstreamSlug ?? entry.actorType}</span>
              <span class="tabular-nums">{formatDurationMs(entry.durationMs)}</span>
              <span>{formatRelativeTime(entry.timestampUtc)}</span>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  </section>
</div>
