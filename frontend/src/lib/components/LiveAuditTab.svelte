<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Copy from '@lucide/svelte/icons/copy';
  import Eraser from '@lucide/svelte/icons/eraser';
  import Pause from '@lucide/svelte/icons/pause';
  import Play from '@lucide/svelte/icons/play';
  import Radio from '@lucide/svelte/icons/radio';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import Scissors from '@lucide/svelte/icons/scissors';
  import Search from '@lucide/svelte/icons/search';
  import ShieldAlert from '@lucide/svelte/icons/shield-alert';
  import X from '@lucide/svelte/icons/x';
  import { api, ApiError } from '../api';
  import {
    AUDIT_DECISION_OPTIONS,
    DEFAULT_CAPTURE_DURATION_MIN,
    MAX_AUDIT_ITEMS
  } from '../constants';
  import {
    copyToClipboard,
    extractErrorMessage,
    formatBytes,
    formatDateTime,
    formatDurationMs,
    formatJsonPreview,
    formatRelativeTime,
    getDecisionBadgeClasses,
    getDecisionDotClasses,
    getTransportBadgeClasses,
    getTransportLabel,
    pluralize
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { AuditLogDto, LiveAuditPayloadDto } from '../types';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  type PayloadEntryState =
    | { status: 'loading' }
    | { status: 'loaded'; payload: LiveAuditPayloadDto }
    | { status: 'missing' }
    | { status: 'error'; message: string };

  let filterDecision = $state(consoleStore.auditFilter.decision);
  let filterUpstream = $state(consoleStore.auditFilter.upstreamSlug);
  let filterProfile = $state(consoleStore.auditFilter.profileSlug);
  let searchQuery = $state('');

  let expandedIds = $state<Record<string, boolean>>({});
  let payloadCache = $state.raw<Record<string, PayloadEntryState>>({});
  let copiedKey = $state<string | null>(null);
  let copyTimer: number | null = null;
  let lastClearSeq = consoleStore.auditCaptureClearSeq;

  const payloadAborts = new Map<string, AbortController>();

  $effect(() => {
    const seq = consoleStore.auditCaptureClearSeq;
    if (seq !== lastClearSeq) {
      lastClearSeq = seq;
      for (const ctrl of payloadAborts.values()) {
        ctrl.abort();
      }
      payloadAborts.clear();
      payloadCache = {};
    }
  });

  $effect(() => {
    return () => {
      for (const ctrl of payloadAborts.values()) {
        ctrl.abort();
      }
      payloadAborts.clear();
      if (copyTimer !== null) {
        window.clearTimeout(copyTimer);
        copyTimer = null;
      }
    };
  });

  const capture = $derived(consoleStore.auditCapture);
  const captureAllowed = $derived(capture?.allowedByConfig !== false);
  const captureEnabled = $derived(capture?.enabled === true);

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

  const activeActorFilter = $derived(consoleStore.auditActorFilter);

  function formatActorDisplayName(entry: AuditLogDto): string {
    if (entry.actorName && entry.actorName.trim().length > 0) {
      return entry.actorName;
    }
    if (entry.actorType === 'stdio_local') return 'Local stdio';
    if (entry.actorType === 'admin') return 'Admin';
    return entry.actorType;
  }

  function formatActorLabel(entry: AuditLogDto): string {
    const name = formatActorDisplayName(entry);
    return entry.clientId ? `${name} · ${entry.clientId}` : name;
  }

  function formatActorFilterKey(entry: AuditLogDto): string {
    return `${entry.actorType}:${entry.clientId || formatActorDisplayName(entry)}`;
  }

  const filteredLogs = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    const actorFilter = activeActorFilter;
    const list = consoleStore.auditLogs.filter((entry) => {
      if (actorFilter && formatActorFilterKey(entry) !== actorFilter.queryValue) {
        return false;
      }
      if (!q) return true;
      return (
        (entry.actorName ?? '').toLowerCase().includes(q) ||
        formatActorDisplayName(entry).toLowerCase().includes(q) ||
        (entry.clientId ?? '').toLowerCase().includes(q) ||
        entry.actorType.toLowerCase().includes(q) ||
        (entry.upstreamSlug ?? '').toLowerCase().includes(q) ||
        (entry.toolName ?? '').toLowerCase().includes(q) ||
        (entry.profileSlug ?? '').toLowerCase().includes(q) ||
        entry.requestId.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        (entry.errorCode ?? '').toLowerCase().includes(q)
      );
    });
    return list.map((entry) => ({
      entry,
      isExpanded: Boolean(expandedIds[entry.id]),
      isActorFiltered: Boolean(actorFilter && formatActorFilterKey(entry) === actorFilter.queryValue),
      payloadState: payloadCache[entry.requestId]
    }));
  });

  const hasActiveFilter = $derived(
    filterDecision.length > 0 ||
      filterUpstream.length > 0 ||
      filterProfile.length > 0 ||
      searchQuery.trim().length > 0 ||
      activeActorFilter !== null
  );

  const atCap = $derived(consoleStore.auditLogs.length >= MAX_AUDIT_ITEMS);

  function relativeTime(iso: string | null | undefined): string {
    void consoleStore.relativeTimeTick;
    return formatRelativeTime(iso);
  }

  async function applyFilters(serverSearchOverride?: string): Promise<void> {
    const nextSearch =
      serverSearchOverride !== undefined
        ? serverSearchOverride
        : (activeActorFilter?.serverSearch ?? '');
    await consoleStore.setAuditFilter({
      decision: filterDecision,
      upstreamSlug: filterUpstream,
      profileSlug: filterProfile,
      search: nextSearch
    });
  }

  async function toggleActorFilter(entry: AuditLogDto): Promise<void> {
    const queryValue = formatActorFilterKey(entry);
    if (activeActorFilter && activeActorFilter.queryValue === queryValue) {
      await clearActorFilter();
      return;
    }

    const serverSearch = (entry.clientId ?? entry.actorName ?? '').trim();
    consoleStore.setAuditActorFilter({
      label: formatActorLabel(entry),
      queryValue,
      serverSearch
    });

    if (serverSearch !== (consoleStore.auditFilter.search ?? '')) {
      await applyFilters(serverSearch);
    }
  }

  async function clearActorFilter(): Promise<void> {
    const hadServerSearch = Boolean((consoleStore.auditFilter.search ?? '').trim());
    consoleStore.setAuditActorFilter(null);
    if (hadServerSearch) {
      await applyFilters('');
    }
  }

  async function clearFilters(): Promise<void> {
    filterDecision = '';
    filterUpstream = '';
    filterProfile = '';
    searchQuery = '';
    consoleStore.setAuditActorFilter(null);
    await applyFilters('');
  }

  function setPayloadState(requestId: string, next: PayloadEntryState): void {
    payloadCache = { ...payloadCache, [requestId]: next };
  }

  async function fetchPayload(requestId: string): Promise<void> {
    if (!requestId) return;
    payloadAborts.get(requestId)?.abort();
    const controller = new AbortController();
    payloadAborts.set(requestId, controller);
    setPayloadState(requestId, { status: 'loading' });

    try {
      const payload = await api.getAuditPayload(requestId, controller.signal);
      if (controller.signal.aborted) return;
      setPayloadState(requestId, { status: 'loaded', payload });
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof ApiError && err.status === 404) {
        setPayloadState(requestId, { status: 'missing' });
        return;
      }
      setPayloadState(requestId, { status: 'error', message: extractErrorMessage(err) });
    } finally {
      if (payloadAborts.get(requestId) === controller) {
        payloadAborts.delete(requestId);
      }
    }
  }

  function toggleExpand(entryId: string, requestId: string): void {
    const nextExpanded = !expandedIds[entryId];
    expandedIds = { ...expandedIds, [entryId]: nextExpanded };
    if (nextExpanded) {
      const existing = payloadCache[requestId];
      if (!existing || existing.status === 'error') {
        void fetchPayload(requestId);
      }
    }
  }

  async function copyValue(key: string, value: string, toastMessage?: string): Promise<void> {
    const ok = await copyToClipboard(value);
    if (!ok) return;
    copiedKey = key;
    if (copyTimer !== null) window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      copiedKey = null;
      copyTimer = null;
    }, 1800);
    if (toastMessage) {
      consoleStore.pushToast('success', toastMessage);
    }
  }

  function buildCombinedPayloadJson(payload: LiveAuditPayloadDto): string {
    let parsedArgs: unknown = payload.argsJson;
    let parsedResult: unknown = payload.resultJson;
    try {
      parsedArgs = JSON.parse(payload.argsJson);
    } catch {
      parsedArgs = payload.argsJson;
    }
    try {
      parsedResult = JSON.parse(payload.resultJson);
    } catch {
      parsedResult = payload.resultJson;
    }
    return JSON.stringify(
      {
        requestId: payload.requestId,
        requestArgs: parsedArgs,
        responsePreview: parsedResult,
        meta: {
          argsBytes: payload.argsBytes,
          argsTruncated: payload.argsTruncated,
          resultBytes: payload.resultBytes,
          resultTruncated: payload.resultTruncated
        }
      },
      null,
      2
    );
  }
</script>

<div class="space-y-4">
  <div class="space-y-3 rounded-xl border border-line bg-surface p-4">
    <div class="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
      <div>
        <label for="audit-search" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Search loaded
        </label>
        <div class="relative">
          <Search
            class="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-dim"
          />
          <input
            id="audit-search"
            type="search"
            bind:value={searchQuery}
            placeholder="Actor, clientId, upstream, tool, requestId..."
            class="w-full rounded-lg border border-line bg-canvas py-2 pl-8 pr-3 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
          />
        </div>
      </div>

      <div>
        <label for="audit-decision" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Decision
        </label>
        <select
          id="audit-decision"
          bind:value={filterDecision}
          onchange={() => void applyFilters()}
          class="w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent"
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
          onchange={() => void applyFilters()}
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
          onchange={() => void applyFilters()}
        />
      </div>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2.5 border-t border-line pt-3 text-xs text-ink-dim">
      <div class="flex flex-wrap items-center gap-3">
        <span class="tabular-nums">
          <strong class="font-mono text-ink-muted">{filteredLogs.length}</strong>
          {filteredLogs.length === 1 ? 'entry' : 'entries'} shown
          {#if (searchQuery.trim() || activeActorFilter) && filteredLogs.length !== consoleStore.auditLogs.length}
            <span class="text-ink-dim"> of {consoleStore.auditLogs.length} loaded</span>
          {/if}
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

      <div class="flex flex-wrap items-center gap-2">
        {#if consoleStore.pendingAuditEntries.length > 0}
          <span
            class="rounded-md border border-amber-500/30 bg-amber-500/15 px-2 py-1 font-mono text-[11px] text-amber-300 tabular-nums"
          >
            {consoleStore.pendingAuditEntries.length} buffered
          </span>
        {/if}

        <button
          type="button"
          aria-pressed={consoleStore.pausedAuditStream}
          onclick={consoleStore.togglePauseAuditStream}
          class={[
            'inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors',
            consoleStore.pausedAuditStream
              ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
              : 'border-line bg-canvas text-ink hover:bg-surface-elevated'
          ]}
        >
          {#if consoleStore.pausedAuditStream}
            <Play class="h-3.5 w-3.5" />
            Resume stream
          {:else}
            <Pause class="h-3.5 w-3.5" />
            Pause stream
          {/if}
        </button>

        <button
          type="button"
          disabled={consoleStore.loadingAudit}
          onclick={() => consoleStore.loadAudit(true)}
          aria-label="Reload audit entries"
          title="Reload audit entries"
          class="cursor-pointer rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
        >
          <RefreshCw class={['h-3.5 w-3.5', consoleStore.loadingAudit && 'animate-spin']} />
        </button>
      </div>
    </div>
  </div>

  <!-- Opt-in RAM-Only Live Payload Inspector Bar -->
  <div
    class="flex flex-col justify-between gap-2.5 rounded-xl border border-line bg-surface px-4 py-2.5 sm:flex-row sm:items-center"
  >
    <div class="flex flex-wrap items-center gap-2.5">
      <button
        type="button"
        disabled={!captureAllowed || consoleStore.auditCaptureBusy}
        aria-pressed={captureEnabled}
        onclick={() => {
          void consoleStore.setAuditCapture(!captureEnabled, DEFAULT_CAPTURE_DURATION_MIN);
        }}
        title={capture?.expiresUtc
          ? `Capture window expires ${formatDateTime(capture.expiresUtc)}`
          : captureAllowed
            ? 'Toggle opt-in RAM-only payload capture'
            : 'Disabled by Muara__Security__AllowLivePayloadCapture=false'}
        class={[
          'inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55',
          captureEnabled
            ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
            : 'border-line bg-surface-elevated text-ink-muted hover:text-ink'
        ]}
      >
        <span
          class={[
            'h-1.5 w-1.5 rounded-full',
            captureEnabled ? 'animate-pulse-soft bg-emerald-400' : 'bg-zinc-500'
          ]}
        ></span>
        <span>
          {#if !captureAllowed}
            Payload Capture: Disabled
          {:else if captureEnabled}
            Payload Capture: On ({DEFAULT_CAPTURE_DURATION_MIN}m)
          {:else}
            Payload Capture: Off
          {/if}
        </span>
      </button>

      <span class="font-mono text-[11px] text-ink-dim">
        {#if !captureAllowed}
          Disabled by configuration
        {:else if capture}
          RAM-only · max {capture.maxEntries} · {formatBytes(capture.maxBytesPerField)} cap · redacted ({capture.bufferedCount} in RAM)
        {:else}
          RAM-only · max 64 · 4 KB cap · redacted
        {/if}
      </span>
    </div>

    {#if captureAllowed}
      <button
        type="button"
        disabled={consoleStore.auditCaptureBusy}
        onclick={() => {
          void consoleStore.clearAuditCapture();
        }}
        class="inline-flex w-fit cursor-pointer items-center gap-1 rounded-md border border-line bg-surface-elevated px-2.5 py-1 text-xs font-medium text-ink-muted transition-colors hover:border-line-strong hover:text-ink disabled:opacity-50"
      >
        <Eraser class="h-3 w-3" />
        Clear
      </button>
    {/if}
  </div>

  {#if activeActorFilter}
    <div
      class="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-accent bg-surface px-3.5 py-2 text-xs"
    >
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-ink-dim">Filtered by actor:</span>
        <span
          class="inline-flex items-center gap-1.5 rounded-full border border-accent bg-accent-soft/50 px-2.5 py-0.5 font-mono text-[11px] text-accent-bright"
        >
          <span>{activeActorFilter.label}</span>
          <button
            type="button"
            aria-label="Clear actor filter"
            onclick={() => void clearActorFilter()}
            class="cursor-pointer rounded-full p-0.5 transition-colors hover:bg-accent/30"
          >
            <X class="h-3 w-3" />
          </button>
        </span>
      </div>
      <button
        type="button"
        onclick={() => void clearActorFilter()}
        class="cursor-pointer text-xs font-medium text-ink-muted transition-colors hover:text-ink"
      >
        Clear
      </button>
    </div>
  {/if}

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
    {:else if filteredLogs.length === 0}
      <div class="px-6 py-12 text-center text-sm text-ink-dim">
        No audit entries match the current filters.
      </div>
    {:else}
      <div class="muara-scroll overflow-x-auto">
        <table class="w-full min-w-[920px] border-collapse text-left text-xs">
          <thead class="border-b border-line bg-surface-elevated text-[11px] uppercase tracking-wider text-ink-dim">
            <tr>
              <th class="w-8 py-2.5 pl-3 pr-1 font-medium" aria-label="Expand"></th>
              <th class="px-3 py-2.5 font-medium">Time</th>
              <th class="px-4 py-2.5 font-medium">Decision</th>
              <th class="px-4 py-2.5 font-medium">Upstream / Tool</th>
              <th class="px-4 py-2.5 text-right font-medium">Duration</th>
              <th class="px-4 py-2.5 font-medium">Summary &amp; Trace</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each filteredLogs as { entry, isExpanded, isActorFiltered, payloadState } (entry.id)}
              <tr
                onclick={() => toggleExpand(entry.id, entry.requestId)}
                class={[
                  'cursor-pointer align-top transition-colors hover:bg-surface-elevated/60',
                  isExpanded && 'bg-surface-elevated/50'
                ]}
              >
                <td class="w-8 py-3 pl-3 pr-1">
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    aria-label={`${isExpanded ? 'Collapse' : 'Expand'} details for ${entry.requestId}`}
                    onclick={(e) => {
                      e.stopPropagation();
                      toggleExpand(entry.id, entry.requestId);
                    }}
                    class="cursor-pointer rounded p-1 text-ink-dim hover:text-ink"
                  >
                    {#if isExpanded}
                      <ChevronDown class="h-3.5 w-3.5" />
                    {:else}
                      <ChevronRight class="h-3.5 w-3.5" />
                    {/if}
                  </button>
                </td>
                <td
                  class="cursor-help whitespace-nowrap px-3 py-3 font-mono text-ink-muted tabular-nums"
                  title={formatDateTime(entry.timestampUtc)}
                >
                  {relativeTime(entry.timestampUtc)}
                </td>
                <td class="whitespace-nowrap px-4 py-3">
                  <span
                    class={['inline-flex items-center gap-1.5 font-medium capitalize text-ink']}
                  >
                    <span class={['h-2 w-2 shrink-0 rounded-full', getDecisionDotClasses(entry.decision)]}></span>
                    {entry.decision}
                  </span>
                </td>
                <td class="whitespace-nowrap px-4 py-3">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span class="font-mono font-medium text-ink">
                      {entry.upstreamSlug ?? '—'}
                    </span>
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
                    {#if entry.profileSlug}
                      <span class="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-ink-dim">
                        {entry.profileSlug}
                      </span>
                    {/if}
                  </div>
                  {#if entry.toolName}
                    <div
                      class="mt-0.5 max-w-[220px] truncate font-mono text-[11px] text-accent-bright"
                      title={entry.toolName}
                    >
                      {entry.toolName}
                    </div>
                  {/if}
                </td>
                <td class="whitespace-nowrap px-4 py-3 text-right font-mono text-ink-muted tabular-nums">
                  {formatDurationMs(entry.durationMs)}
                </td>
                <td class="min-w-[260px] max-w-md px-4 py-3">
                  <div class="break-words text-xs leading-snug text-ink-muted">{entry.summary}</div>
                  <div class="mt-1.5 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      aria-pressed={isActorFiltered}
                      aria-label={`Filter by actor ${formatActorLabel(entry)}`}
                      title={`Filter stream by actor (${entry.actorType})`}
                      onclick={(e) => {
                        e.stopPropagation();
                        void toggleActorFilter(entry);
                      }}
                      class={[
                        'inline-flex max-w-full cursor-pointer items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] transition-colors',
                        isActorFiltered
                          ? 'border-accent bg-accent-soft/50 text-accent-bright'
                          : 'border-line-strong bg-canvas text-ink-muted hover:border-accent hover:text-accent-bright'
                      ]}
                    >
                      <span class="text-ink-dim">{entry.actorType}</span>
                      <span class="text-ink-dim">·</span>
                      <span class="truncate font-sans font-medium text-ink">
                        {formatActorDisplayName(entry)}
                      </span>
                      {#if entry.clientId}
                        <span class="text-ink-dim">·</span>
                        <span class="truncate text-accent-bright">{entry.clientId}</span>
                      {/if}
                    </button>
                    <button
                      type="button"
                      onclick={(e) => {
                        e.stopPropagation();
                        void copyValue(`req:${entry.requestId}`, entry.requestId, 'Copied requestId.');
                      }}
                      aria-label={`Copy request ID ${entry.requestId}`}
                      class="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-ink-dim transition-colors hover:border-line-strong hover:text-ink"
                    >
                      <span>{entry.requestId.length > 11 ? `${entry.requestId.slice(0, 10)}…` : entry.requestId}</span>
                      {#if copiedKey === `req:${entry.requestId}`}
                        <Check class="h-2.5 w-2.5 text-emerald-400" />
                      {:else}
                        <Copy class="h-2.5 w-2.5" />
                      {/if}
                    </button>
                    {#if entry.errorCode}
                      <span class="font-mono text-[10px] text-rose-300">{entry.errorCode}</span>
                    {/if}
                    {#if payloadState?.status === 'loaded'}
                      <span
                        class="rounded border border-sky-500/25 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-accent-bright"
                      >
                        payload
                      </span>
                    {/if}
                  </div>
                </td>
              </tr>

              {#if isExpanded}
                <tr class="bg-canvas">
                  <td colspan="6" class="border-t border-line px-4 py-3">
                    <div class="overflow-hidden rounded-lg border border-line bg-surface">
                      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-elevated px-3.5 py-2 font-mono text-[11px]">
                        <div class="flex flex-wrap items-center gap-2">
                          <span class="text-ink-dim">{formatDateTime(entry.timestampUtc)}</span>
                          <span
                            class={[
                              'rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                              getDecisionBadgeClasses(entry.decision)
                            ]}
                          >
                            {entry.decision}
                          </span>
                          <span class="text-ink-muted">[{entry.upstreamSlug ?? 'gateway'}]</span>
                          {#if entry.toolName}
                            <span class="font-medium text-accent-bright">{entry.toolName}</span>
                          {/if}
                          <span class="text-ink-dim">· {formatDurationMs(entry.durationMs)}</span>
                          {#if entry.profileSlug}
                            <span class="text-ink-dim">· profile:{entry.profileSlug}</span>
                          {/if}
                          <span class="text-ink-muted">
                            · actor:{entry.actorType} ({formatActorLabel(entry)})
                          </span>
                          {#if entry.errorCode}
                            <span class="text-rose-300">· {entry.errorCode}</span>
                          {/if}
                        </div>

                        <div class="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            onclick={() => copyValue(`full:${entry.requestId}`, entry.requestId, 'Copied requestId.')}
                            class="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-canvas px-2 py-0.5 text-[10px] text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
                          >
                            {#if copiedKey === `full:${entry.requestId}`}
                              <Check class="h-2.5 w-2.5 text-emerald-400" />
                            {:else}
                              <Copy class="h-2.5 w-2.5" />
                            {/if}
                            {entry.requestId}
                          </button>

                          {#if payloadState?.status === 'loaded'}
                            <button
                              type="button"
                              onclick={() =>
                                copyValue(
                                  `json:${entry.requestId}`,
                                  buildCombinedPayloadJson(payloadState.payload),
                                  'Copied payload JSON.'
                                )}
                              class="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-canvas px-2 py-0.5 text-[10px] text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
                            >
                              {#if copiedKey === `json:${entry.requestId}`}
                                <Check class="h-2.5 w-2.5 text-emerald-400" />
                                Copied
                              {:else}
                                <Copy class="h-2.5 w-2.5" />
                                Copy JSON
                              {/if}
                            </button>
                          {/if}
                        </div>
                      </div>

                      {#if !payloadState || payloadState.status === 'loading'}
                        <div class="px-4 py-4 font-mono text-[11px] text-ink-dim">
                          Checking RAM payload buffer...
                        </div>
                      {:else if payloadState.status === 'error'}
                        <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs text-rose-200">
                          <span>Failed to load payload: {payloadState.message}</span>
                          <button
                            type="button"
                            onclick={() => fetchPayload(entry.requestId)}
                            class="cursor-pointer rounded border border-rose-500/40 px-2.5 py-1 text-[11px] font-medium text-rose-100 hover:bg-rose-500/20"
                          >
                            Retry
                          </button>
                        </div>
                      {:else if payloadState.status === 'missing'}
                        <div class="flex flex-col justify-between gap-3 px-4 py-3.5 text-xs sm:flex-row sm:items-center">
                          <div class="flex items-start gap-2 text-ink-muted">
                            <ShieldAlert class="mt-0.5 h-4 w-4 shrink-0 text-ink-dim" />
                            <span>
                              {#if !captureAllowed}
                                Live payload capture is disabled by configuration (<code class="font-mono text-ink">AllowLivePayloadCapture=false</code>).
                              {:else if !captureEnabled}
                                Live payload capture is off. Click 'Capture {DEFAULT_CAPTURE_DURATION_MIN}m' to inspect new redacted payloads in RAM.
                              {:else}
                                No captured payload in RAM for this request (it may have occurred before capture started, expired, or been evicted).
                              {/if}
                            </span>
                          </div>

                          {#if captureAllowed && !captureEnabled}
                            <button
                              type="button"
                              disabled={consoleStore.auditCaptureBusy}
                              onclick={() => {
                                void consoleStore.setAuditCapture(true, DEFAULT_CAPTURE_DURATION_MIN);
                              }}
                              class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-zinc-950 transition-colors hover:bg-accent-bright disabled:opacity-50"
                            >
                              <Radio class="h-3.5 w-3.5" />
                              Capture {DEFAULT_CAPTURE_DURATION_MIN}m
                            </button>
                          {/if}
                        </div>
                      {:else}
                        <div class="grid grid-cols-1 gap-3 p-3.5 lg:grid-cols-2">
                          <div class="space-y-1.5">
                            <div class="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                              <span class="text-ink-muted">Request Arguments</span>
                              <div class="flex items-center gap-1.5">
                                <span class="text-ink-dim tabular-nums">{formatBytes(payloadState.payload.argsBytes)}</span>
                                {#if payloadState.payload.argsTruncated}
                                  <span class="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
                                    <Scissors class="h-2.5 w-2.5" />
                                    truncated
                                  </span>
                                {/if}
                              </div>
                            </div>
                            <pre
                              class="muara-scroll max-h-64 overflow-auto rounded-md border border-line bg-canvas p-3 font-mono text-[11px] leading-relaxed text-zinc-200">{formatJsonPreview(payloadState.payload.argsJson)}</pre>
                          </div>

                          <div class="space-y-1.5">
                            <div class="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                              <span class="text-ink-muted">Result Preview</span>
                              <div class="flex items-center gap-1.5">
                                <span class="text-ink-dim tabular-nums">{formatBytes(payloadState.payload.resultBytes)}</span>
                                {#if payloadState.payload.resultTruncated}
                                  <span class="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
                                    <Scissors class="h-2.5 w-2.5" />
                                    truncated
                                  </span>
                                {/if}
                              </div>
                            </div>
                            <pre
                              class="muara-scroll max-h-64 overflow-auto rounded-md border border-line bg-canvas p-3 font-mono text-[11px] leading-relaxed text-zinc-200">{formatJsonPreview(payloadState.payload.resultJson)}</pre>
                          </div>
                        </div>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-surface-elevated px-5 py-3 text-xs">
        <span class="font-mono text-ink-dim tabular-nums">
          {#if atCap}
            {consoleStore.auditLogs.length} entries · buffer cap ({MAX_AUDIT_ITEMS}) reached; narrow filters for older rows
          {:else}
            Showing {filteredLogs.length} of {pluralize(consoleStore.auditLogs.length, 'entry', 'entries')} · buffered in memory (cap {MAX_AUDIT_ITEMS})
          {/if}
        </span>

        {#if consoleStore.auditHasMore && !atCap}
          <button
            type="button"
            disabled={consoleStore.loadingOlderAudit}
            onclick={() => consoleStore.loadAudit(false)}
            class="cursor-pointer rounded-lg border border-line bg-surface px-3.5 py-1.5 font-medium text-ink transition-colors hover:border-line-strong disabled:opacity-50"
          >
            {consoleStore.loadingOlderAudit ? 'Loading...' : 'Load older'}
          </button>
        {/if}
      </div>
    {/if}
  </div>
</div>
