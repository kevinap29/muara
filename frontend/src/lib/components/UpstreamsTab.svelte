<script lang="ts">
  import Pause from '@lucide/svelte/icons/pause';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Play from '@lucide/svelte/icons/play';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Search from '@lucide/svelte/icons/search';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import Wrench from '@lucide/svelte/icons/wrench';
  import { api } from '../api';
  import {
    extractErrorMessage,
    formatDateTime,
    formatRelativeTime,
    getHealthBadgeClasses,
    getHealthDotClasses,
    getHealthLabel,
    getTransportBadgeClasses,
    getTransportLabel,
    pluralize
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { HealthState, UpstreamDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import ToolInspectorDialog from './ToolInspectorDialog.svelte';
  import UpstreamFormDialog from './UpstreamFormDialog.svelte';

  function formatStdioSummary(item: UpstreamDto): string {
    const command = item.stdioCommand?.trim() || 'stdio';
    const args = item.stdioArgs ?? [];
    return args.length > 0 ? `${command} ${args.join(' ')}` : command;
  }

  const healthFilterOptions: ReadonlyArray<{ value: 'all' | HealthState; label: string }> = [
    { value: 'all', label: 'All' },
    { value: 'online', label: 'Online' },
    { value: 'degraded', label: 'Degraded' },
    { value: 'offline', label: 'Offline' },
    { value: 'paused', label: 'Paused' }
  ];

  let searchQuery = $state('');
  let healthFilter = $state<'all' | HealthState>('all');
  let refreshingSlug = $state<string | null>(null);
  let togglingSlug = $state<string | null>(null);

  let modalOpen = $state(false);
  let editingUpstream = $state.raw<UpstreamDto | null>(null);
  let deleteTarget = $state.raw<UpstreamDto | null>(null);
  let deleting = $state(false);
  let inspectorUpstream = $state.raw<UpstreamDto | null>(null);

  const filteredUpstreams = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return consoleStore.upstreams.filter((item) => {
      if (healthFilter !== 'all' && item.healthState !== healthFilter) return false;
      if (!q) return true;
      return (
        item.slug.toLowerCase().includes(q) ||
        item.displayName.toLowerCase().includes(q) ||
        item.url.toLowerCase().includes(q) ||
        (item.stdioCommand ?? '').toLowerCase().includes(q)
      );
    });
  });

  function relativeChecked(iso: string | null): string {
    void consoleStore.relativeTimeTick;
    return formatRelativeTime(iso);
  }

  function openCreateModal(): void {
    editingUpstream = null;
    modalOpen = true;
  }

  function openEditModal(item: UpstreamDto): void {
    editingUpstream = item;
    modalOpen = true;
  }

  async function handleSaved(slug: string, testAfterSave: boolean, isEdit: boolean): Promise<void> {
    modalOpen = false;
    editingUpstream = null;
    await consoleStore.refreshUpstreamsAndProfiles();
    if (testAfterSave) {
      await runRefresh(slug, true);
    } else {
      consoleStore.pushToast(
        'success',
        isEdit ? `Updated upstream "${slug}".` : `Added upstream "${slug}".`
      );
    }
  }

  async function runRefresh(slug: string, afterSave = false): Promise<void> {
    refreshingSlug = slug;
    try {
      const result = await api.refreshUpstream(slug);
      await consoleStore.refreshUpstreamsAndProfiles();
      if (result.reachable) {
        consoleStore.pushToast(
          'success',
          `${afterSave ? 'Saved & connected' : 'Refreshed'} "${slug}": ${pluralize(result.discoveredToolCount, 'tool')} (${result.latencyMs}ms).`
        );
      } else {
        consoleStore.pushToast(
          'warning',
          afterSave
            ? `"${slug}" saved, unreachable: ${result.message ?? result.errorCode ?? 'connection failed'}.`
            : `"${slug}" unreachable: ${result.message ?? result.errorCode ?? 'connection failed'}.`
        );
      }
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      refreshingSlug = null;
    }
  }

  async function toggleUpstream(item: UpstreamDto): Promise<void> {
    if (togglingSlug) return;
    togglingSlug = item.slug;
    try {
      await api.toggleUpstream(item.slug, !item.enabled);
      await consoleStore.refreshUpstreamsAndProfiles();
      consoleStore.pushToast(
        'info',
        `${!item.enabled ? 'Enabled' : 'Paused'} upstream "${item.slug}".`
      );
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      togglingSlug = null;
    }
  }

  async function confirmDelete(): Promise<void> {
    if (!deleteTarget || deleting) return;
    deleting = true;
    const slug = deleteTarget.slug;
    try {
      await api.deleteUpstream(slug);
      deleteTarget = null;
      await consoleStore.refreshUpstreamsAndProfiles();
      consoleStore.pushToast('success', `Deleted upstream "${slug}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      deleting = false;
    }
  }
</script>

<div class="space-y-5">
  <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
    <div class="flex flex-1 flex-wrap items-center gap-2.5">
      <div class="relative w-full sm:max-w-xs">
        <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-dim" />
        <input
          type="search"
          bind:value={searchQuery}
          placeholder="Search slug, name, URL, or command..."
          aria-label="Search upstreams"
          class="w-full rounded-lg border border-line bg-surface py-2 pl-9 pr-3 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
        />
      </div>

      <div
        role="group"
        aria-label="Filter upstreams by health"
        class="flex flex-wrap items-center gap-1 rounded-lg border border-line bg-surface p-1"
      >
        {#each healthFilterOptions as opt (opt.value)}
          <button
            type="button"
            aria-pressed={healthFilter === opt.value}
            onclick={() => {
              healthFilter = opt.value;
            }}
            class={[
              'cursor-pointer rounded-md border px-2.5 py-1 text-xs font-medium transition-colors',
              healthFilter === opt.value
                ? 'border-accent/40 bg-accent/15 text-accent-bright'
                : 'border-transparent text-ink-muted hover:text-ink'
            ]}
          >
            {opt.label}
          </button>
        {/each}
      </div>
    </div>

    <button
      type="button"
      onclick={openCreateModal}
      class="inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-accent-bright"
    >
      <Plus class="h-4 w-4" />
      Add Upstream
    </button>
  </div>

  <div class="overflow-hidden rounded-xl border border-line bg-surface">
    {#if consoleStore.loadingData && consoleStore.upstreams.length === 0}
      <div class="px-6 py-12 text-center text-sm text-ink-dim">Loading upstreams...</div>
    {:else if consoleStore.upstreams.length === 0}
      <div class="px-6 py-12 text-center">
        <p class="text-sm font-medium text-ink">No upstreams configured yet</p>
        <p class="mt-1 text-xs text-ink-muted">
          Register your first Streamable HTTP or stdio backend to begin aggregating tools.
        </p>
        <button
          type="button"
          onclick={openCreateModal}
          class="mt-4 inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-accent-bright"
        >
          <Plus class="h-3.5 w-3.5" />
          Add Upstream
        </button>
      </div>
    {:else if filteredUpstreams.length === 0}
      <div class="px-6 py-12 text-center text-sm text-ink-dim">
        No upstreams match your current search or health filter.
      </div>
    {:else}
      <div class="muara-scroll overflow-x-auto">
        <table class="w-full min-w-[820px] border-collapse text-left text-sm">
          <thead class="border-b border-line bg-surface-elevated text-[11px] uppercase tracking-wider text-ink-dim">
            <tr>
              <th class="px-4 py-2.5 font-medium">Upstream</th>
              <th class="px-4 py-2.5 font-medium">Health</th>
              <th class="px-4 py-2.5 font-medium">Auth</th>
              <th class="px-4 py-2.5 text-right font-medium">Tools</th>
              <th class="px-4 py-2.5 font-medium">Timeouts</th>
              <th
                class="px-4 py-2.5 font-medium"
                title="Last health probe or tool discovery check (UTC)"
              >
                Checked
              </th>
              <th class="px-4 py-2.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each filteredUpstreams as item (item.id)}
              <tr class="transition-colors hover:bg-surface-elevated/60">
                <td class="px-4 py-3.5">
                  <div class="flex flex-col">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="font-medium text-ink">{item.displayName}</span>
                      <span class="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
                        {item.slug}
                      </span>
                      <span
                        class={[
                          'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none',
                          getTransportBadgeClasses(item.transportType)
                        ]}
                      >
                        {getTransportLabel(item.transportType)}
                      </span>
                    </div>
                    {#if item.transportType === 'stdio'}
                      <span
                        class="mt-0.5 max-w-xs truncate font-mono text-xs text-ink-dim"
                        title={formatStdioSummary(item)}
                      >
                        {formatStdioSummary(item)}
                      </span>
                    {:else}
                      <span class="mt-0.5 max-w-xs truncate font-mono text-xs text-ink-dim" title={item.url}>
                        {item.url}
                      </span>
                    {/if}
                    {#if item.lastError && item.healthState !== 'online' && item.healthState !== 'paused'}
                      <span class="mt-1 max-w-xs truncate text-[11px] text-rose-300" title={item.lastError}>
                        {item.lastError}
                      </span>
                    {/if}
                  </div>
                </td>
                <td class="px-4 py-3.5">
                  <span
                    class={['inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium', getHealthBadgeClasses(item.healthState)]}
                  >
                    <span class={['h-1.5 w-1.5 rounded-full', getHealthDotClasses(item.healthState)]}></span>
                    {getHealthLabel(item.healthState)}
                  </span>
                </td>
                <td class="px-4 py-3.5 text-xs">
                  <div class="flex flex-wrap items-center gap-1.5">
                    {#if item.transportType === 'stdio'}
                      <span class="font-mono text-ink-muted">isolated env</span>
                      {#if item.hasEnvSecrets}
                        <span
                          title="Encrypted env secrets stored"
                          class="inline-flex items-center gap-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300"
                        >
                          <ShieldCheck class="h-3 w-3" />
                          env secret
                        </span>
                      {/if}
                    {:else}
                      <span class="font-mono text-ink-muted">
                        {item.authType === 'custom_header'
                          ? item.authHeaderName || 'custom_header'
                          : item.authType}
                      </span>
                      {#if item.hasSecret}
                        <span
                          title="Encrypted secret stored"
                          class="inline-flex items-center gap-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300"
                        >
                          <ShieldCheck class="h-3 w-3" />
                          secret
                        </span>
                      {/if}
                    {/if}
                  </div>
                </td>
                <td class="px-4 py-3.5 text-right">
                  <button
                    type="button"
                    onclick={() => {
                      inspectorUpstream = item;
                    }}
                    title="Inspect discovered tools"
                    aria-label={`Inspect ${pluralize(item.discoveredToolCount, 'discovered tool')} for ${item.displayName}`}
                    class="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-line bg-surface-elevated px-2.5 py-1 font-mono text-xs text-accent-bright tabular-nums transition-colors hover:border-accent/40 hover:bg-accent/10"
                  >
                    <span>{item.discoveredToolCount}</span>
                    <Wrench class="h-3 w-3" />
                  </button>
                </td>
                <td class="px-4 py-3.5 font-mono text-xs text-ink-muted tabular-nums">
                  {item.discoveryTimeoutSec}s / {item.callTimeoutSec}s
                </td>
                <td
                  class="cursor-help whitespace-nowrap px-4 py-3.5 text-xs text-ink-dim"
                  title={`Last probed / checked: ${formatDateTime(item.lastCheckedUtc)}`}
                >
                  {relativeChecked(item.lastCheckedUtc)}
                </td>
                <td class="px-4 py-3.5">
                  <div class="flex items-center justify-end gap-1.5">
                    <button
                      type="button"
                      disabled={togglingSlug === item.slug}
                      onclick={() => toggleUpstream(item)}
                      aria-label={item.enabled
                        ? `Pause ${item.displayName}`
                        : `Resume ${item.displayName}`}
                      title={item.enabled ? 'Pause upstream' : 'Resume upstream'}
                      class={[
                        'cursor-pointer rounded-md border p-1.5 transition-colors disabled:opacity-50',
                        item.enabled
                          ? 'border-line bg-canvas text-ink-muted hover:border-amber-500/40 hover:text-amber-300'
                          : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20'
                      ]}
                    >
                      {#if item.enabled}
                        <Pause class="h-3.5 w-3.5" />
                      {:else}
                        <Play class="h-3.5 w-3.5" />
                      {/if}
                    </button>
                    <button
                      type="button"
                      disabled={refreshingSlug === item.slug}
                      onclick={() => runRefresh(item.slug)}
                      aria-label={`Refresh ${item.slug}`}
                      title="Test connection & refresh tools"
                      class="cursor-pointer rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
                    >
                      <RefreshCw class={['h-3.5 w-3.5', refreshingSlug === item.slug && 'animate-spin']} />
                    </button>
                    <button
                      type="button"
                      onclick={() => openEditModal(item)}
                      aria-label={`Edit ${item.slug}`}
                      title="Edit upstream"
                      class="cursor-pointer rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
                    >
                      <Pencil class="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onclick={() => {
                        deleteTarget = item;
                      }}
                      aria-label={`Delete ${item.slug}`}
                      title="Delete upstream"
                      class="cursor-pointer rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-rose-500/50 hover:text-rose-400"
                    >
                      <Trash2 class="h-3.5 w-3.5" />
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>

<UpstreamFormDialog
  open={modalOpen}
  {editingUpstream}
  onClose={() => {
    modalOpen = false;
    editingUpstream = null;
  }}
  onSaved={handleSaved}
/>

<ToolInspectorDialog
  upstream={inspectorUpstream}
  onClose={() => {
    inspectorUpstream = null;
  }}
/>

<ConfirmDialog
  open={deleteTarget !== null}
  title={deleteTarget ? `Delete upstream "${deleteTarget.slug}"?` : 'Delete upstream?'}
  description="This removes the upstream configuration and encrypted secret, detaches it from all profiles, and drops its discovered tools."
  confirmLabel="Delete upstream"
  busy={deleting}
  onConfirm={confirmDelete}
  onCancel={() => {
    deleteTarget = null;
  }}
/>
