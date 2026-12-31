<script lang="ts">
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import { AUDIT_DECISION_OPTIONS, MAX_AUDIT_ITEMS } from '../constants';
  import {
    formatDateTime,
    formatDurationMs,
    formatRelativeTime,
    getDecisionBadgeClasses,
    getTransportBadgeClasses,
    getTransportLabel
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  let filterDecision = $state(consoleStore.auditFilter.decision);
  let filterUpstream = $state(consoleStore.auditFilter.upstreamSlug);
  let filterProfile = $state(consoleStore.auditFilter.profileSlug);

  const upstreamOptions = $derived<SelectOption[]>(
    consoleStore.upstreams.map((u) => ({
      value: u.slug,
      label: u.displayName,
      hint: u.slug
    }))
  );

  const profileOptions = $derived<SelectOption[]>(
    consoleStore.profiles.map((p) => ({
      value: p.slug,
      label: p.displayName,
      hint: p.slug
    }))
  );

  const hasActiveFilter = $derived(
    filterDecision.length > 0 || filterUpstream.length > 0 || filterProfile.length > 0
  );

  const atCap = $derived(consoleStore.auditLogs.length >= MAX_AUDIT_ITEMS);

  async function applyFilters(): Promise<void> {
    await consoleStore.setAuditFilter({
      decision: filterDecision,
      upstreamSlug: filterUpstream,
      profileSlug: filterProfile
    });
  }

  async function clearFilters(): Promise<void> {
    filterDecision = '';
    filterUpstream = '';
    filterProfile = '';
    await applyFilters();
  }
</script>

<div class="space-y-4">
  <div class="rounded-lg border border-line bg-surface p-4">
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
      <div>
        <label for="audit-decision" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Decision
        </label>
        <select
          id="audit-decision"
          bind:value={filterDecision}
          onchange={applyFilters}
          class="w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
        >
          {#each AUDIT_DECISION_OPTIONS as opt (opt.value || '__all__')}
            <option value={opt.value}>{opt.label}</option>
          {/each}
        </select>
      </div>

      <div>
        <label for="audit-upstream" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Upstream
        </label>
        <SearchableSelect
          id="audit-upstream"
          options={upstreamOptions}
          bind:value={filterUpstream}
          allowEmpty={true}
          emptyLabel="All upstreams"
          ariaLabel="Filter audit logs by upstream"
          onchange={applyFilters}
        />
      </div>

      <div>
        <label for="audit-profile" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Profile
        </label>
        <SearchableSelect
          id="audit-profile"
          options={profileOptions}
          bind:value={filterProfile}
          allowEmpty={true}
          emptyLabel="All profiles"
          ariaLabel="Filter audit logs by profile"
          onchange={applyFilters}
        />
      </div>
    </div>

    <div class="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2.5 text-xs text-ink-dim">
      <div class="flex flex-wrap items-center gap-3">
        <span class="tabular-nums">
          <strong class="font-mono text-ink-muted">{consoleStore.auditLogs.length}</strong>
          {consoleStore.auditLogs.length === 1 ? 'entry' : 'entries'} shown
        </span>
        {#if hasActiveFilter}
          <button
            type="button"
            onclick={clearFilters}
            class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-ink-muted hover:text-ink"
          >
            <RotateCcw class="h-3 w-3" />
            Reset filters
          </button>
        {/if}
      </div>
      <div class="flex items-center gap-2 font-mono text-[11px]">
        <span>SSE: {consoleStore.sseStatus}</span>
        <button
          type="button"
          disabled={consoleStore.loadingAudit}
          onclick={() => consoleStore.loadAudit(true)}
          aria-label="Reload audit entries"
          title="Reload audit entries"
          class="cursor-pointer rounded border border-line bg-canvas p-1 text-ink-muted transition-colors hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
        >
          <RefreshCw class={['h-3 w-3', consoleStore.loadingAudit && 'animate-spin']} />
        </button>
      </div>
    </div>
  </div>

  {#if consoleStore.auditError}
    <div
      role="alert"
      class="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
    >
      {consoleStore.auditError}
    </div>
  {/if}

  <div class="overflow-hidden rounded-xl border border-line bg-surface">
    {#if consoleStore.loadingAudit && consoleStore.auditLogs.length === 0}
      <div class="px-6 py-12 text-center text-sm text-ink-dim">Loading audit stream...</div>
    {:else if consoleStore.auditLogs.length === 0}
      <div class="px-6 py-12 text-center text-sm text-ink-dim">
        No audit entries match the current filters.
      </div>
    {:else}
      <div class="muara-scroll overflow-x-auto">
        <table class="w-full min-w-[920px] border-collapse text-left text-xs">
          <thead class="border-b border-line bg-canvas/60 text-xs font-medium text-ink-dim">
            <tr>
              <th class="px-4 py-3">Time</th>
              <th class="px-4 py-3">Decision</th>
              <th class="px-4 py-3">Actor</th>
              <th class="px-4 py-3">Profile</th>
              <th class="px-4 py-3">Upstream / Tool</th>
              <th class="px-4 py-3 text-right">Duration</th>
              <th class="px-4 py-3">Summary</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each consoleStore.auditLogs as entry (entry.id)}
              <tr class="hover:bg-surface-elevated/50">
                <td class="whitespace-nowrap px-4 py-3 font-mono text-ink-dim" title={formatDateTime(entry.timestampUtc)}>
                  {formatRelativeTime(entry.timestampUtc)}
                </td>
                <td class="px-4 py-3">
                  <span
                    class={['inline-flex rounded-full border px-2 py-0.5 font-medium capitalize', getDecisionBadgeClasses(entry.decision)]}
                  >
                    {entry.decision}
                  </span>
                </td>
                <td class="px-4 py-3 font-mono text-ink-muted">{entry.actorType}</td>
                <td class="px-4 py-3 font-mono text-ink-muted">{entry.profileSlug ?? '—'}</td>
                <td class="px-4 py-3 font-mono text-ink-muted">
                  <div class="flex flex-col gap-0.5">
                    <div class="flex items-center gap-1.5">
                      <span>{entry.upstreamSlug ?? '—'}</span>
                      {#if entry.transportType}
                        <span
                          class={[
                            'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none',
                            getTransportBadgeClasses(entry.transportType)
                          ]}
                        >
                          {getTransportLabel(entry.transportType)}
                        </span>
                      {/if}
                    </div>
                    {#if entry.toolName}
                      <span class="max-w-[200px] truncate text-[11px] text-accent-bright" title={entry.toolName}>
                        {entry.toolName}
                      </span>
                    {/if}
                  </div>
                </td>
                <td class="px-4 py-3 text-right font-mono text-ink-muted tabular-nums">
                  {formatDurationMs(entry.durationMs)}
                </td>
                <td class="max-w-sm px-4 py-3 text-ink">
                  <div class="flex flex-col gap-0.5">
                    <span class="break-words">{entry.summary}</span>
                    {#if entry.errorCode}
                      <span class="font-mono text-[11px] text-rose-300">{entry.errorCode}</span>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      <div class="flex items-center justify-between gap-3 border-t border-line px-5 py-3.5 text-xs">
        <span class="text-ink-dim tabular-nums">
          {#if atCap}
            {consoleStore.auditLogs.length} entries · buffer cap ({MAX_AUDIT_ITEMS}) reached; narrow filters for older rows
          {:else}
            {consoleStore.auditLogs.length} {consoleStore.auditLogs.length === 1 ? 'entry' : 'entries'} · buffered in memory (cap {MAX_AUDIT_ITEMS})
          {/if}
        </span>

        {#if consoleStore.auditHasMore && !atCap}
          <button
            type="button"
            disabled={consoleStore.loadingOlderAudit}
            onclick={() => consoleStore.loadAudit(false)}
            class="cursor-pointer rounded-lg border border-line bg-canvas px-3.5 py-1.5 font-medium text-ink hover:border-line-strong disabled:opacity-50"
          >
            {consoleStore.loadingOlderAudit ? 'Loading...' : 'Load older'}
          </button>
        {/if}
      </div>
    {/if}
  </div>
</div>
