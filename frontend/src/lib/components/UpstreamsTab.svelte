<script lang="ts">
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Search from '@lucide/svelte/icons/search';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
  import type { Attachment } from 'svelte/attachments';
  import { api } from '../api';
  import {
    AUTH_TYPE_OPTIONS,
    DEFAULT_CALL_TIMEOUT_SEC,
    DEFAULT_DISCOVERY_TIMEOUT_SEC,
    MAX_CALL_TIMEOUT_SEC,
    MAX_DISCOVERY_TIMEOUT_SEC,
    TOOL_PREFIX_MODE_OPTIONS
  } from '../constants';
  import {
    extractErrorMessage,
    formatRelativeTime,
    getHealthBadgeClasses,
    getHealthDotClasses,
    getHealthLabel,
    isSameOriginUrl,
    isValidHeaderName,
    isValidSlug
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { AuthType, HealthState, ToolPrefixMode, UpstreamDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let searchQuery = $state('');
  let healthFilter = $state<'all' | HealthState>('all');
  let refreshingSlug = $state<string | null>(null);
  let togglingSlug = $state<string | null>(null);

  let modalOpen = $state(false);
  let editingUpstream = $state.raw<UpstreamDto | null>(null);
  let saving = $state(false);
  let formError = $state<string | null>(null);

  let formSlug = $state('');
  let formDisplayName = $state('');
  let formUrl = $state('');
  let formEnabled = $state(true);
  let formAuthType = $state<AuthType>('none');
  let formAuthHeaderName = $state('');
  let formSecretPlaintext = $state('');
  let formClearSecret = $state(false);
  let formToolPrefixMode = $state<ToolPrefixMode>('auto');
  let formDiscoveryTimeoutSec = $state(DEFAULT_DISCOVERY_TIMEOUT_SEC);
  let formCallTimeoutSec = $state(DEFAULT_CALL_TIMEOUT_SEC);
  let formAttachToDefault = $state(true);

  let deleteTarget = $state.raw<UpstreamDto | null>(null);
  let deleting = $state(false);

  const modalLifecycle: Attachment<HTMLDialogElement> = (dialog) => {
    if (!dialog.open) {
      dialog.showModal();
    }
    return () => {
      if (dialog.open) {
        dialog.close();
      }
    };
  };

  const healthFilterOptions: ReadonlyArray<{ value: 'all' | HealthState; label: string }> = [
    { value: 'all', label: 'All' },
    { value: 'online', label: 'Online' },
    { value: 'degraded', label: 'Degraded' },
    { value: 'offline', label: 'Offline' },
    { value: 'paused', label: 'Paused' }
  ];

  const filteredUpstreams = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return consoleStore.upstreams.filter((item) => {
      if (healthFilter !== 'all' && item.healthState !== healthFilter) return false;
      if (!q) return true;
      return (
        item.slug.toLowerCase().includes(q) ||
        item.displayName.toLowerCase().includes(q) ||
        item.url.toLowerCase().includes(q)
      );
    });
  });

  const secretRotationWarning = $derived.by(() => {
    if (!editingUpstream || !editingUpstream.hasSecret) return false;
    if (formSecretPlaintext.length > 0 || formClearSecret) return false;
    if (formAuthType === 'none') return true;
    const originChanged = !isSameOriginUrl(editingUpstream.url, formUrl.trim());
    const authTypeChanged = editingUpstream.authType !== formAuthType;
    const existingHeader = (editingUpstream.authHeaderName ?? '').trim().toLowerCase();
    const nextHeader = formAuthType === 'custom_header' ? formAuthHeaderName.trim().toLowerCase() : '';
    const headerChanged = existingHeader !== nextHeader;
    return originChanged || authTypeChanged || headerChanged;
  });

  function openCreateModal(): void {
    editingUpstream = null;
    formSlug = '';
    formDisplayName = '';
    formUrl = '';
    formEnabled = true;
    formAuthType = 'none';
    formAuthHeaderName = '';
    formSecretPlaintext = '';
    formClearSecret = false;
    formToolPrefixMode = 'auto';
    formDiscoveryTimeoutSec = DEFAULT_DISCOVERY_TIMEOUT_SEC;
    formCallTimeoutSec = DEFAULT_CALL_TIMEOUT_SEC;
    formAttachToDefault = true;
    formError = null;
    modalOpen = true;
  }

  function openEditModal(item: UpstreamDto): void {
    editingUpstream = item;
    formSlug = item.slug;
    formDisplayName = item.displayName;
    formUrl = item.url;
    formEnabled = item.enabled;
    formAuthType = item.authType;
    formAuthHeaderName = item.authHeaderName ?? '';
    formSecretPlaintext = '';
    formClearSecret = false;
    formToolPrefixMode = item.toolPrefixMode;
    formDiscoveryTimeoutSec = item.discoveryTimeoutSec;
    formCallTimeoutSec = item.callTimeoutSec;
    formAttachToDefault = true;
    formError = null;
    modalOpen = true;
  }

  function closeModal(): void {
    if (saving) return;
    modalOpen = false;
    formSecretPlaintext = '';
    formError = null;
  }

  function validateForm(): string | null {
    const slug = formSlug.trim();
    if (!editingUpstream && !isValidSlug(slug)) {
      return 'Slug must be 1–64 lowercase alphanumeric characters, "-" or "_", starting with a letter or digit.';
    }
    if (!formDisplayName.trim()) {
      return 'Display name is required.';
    }
    try {
      const parsed = new URL(formUrl.trim());
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return 'URL must start with http:// or https://.';
      }
    } catch {
      return 'Enter a valid absolute http:// or https:// URL.';
    }
    if (formAuthType === 'custom_header' && !isValidHeaderName(formAuthHeaderName)) {
      return 'Enter a valid HTTP header name (letters, digits, "-", "_").';
    }
    if (
      !Number.isFinite(formDiscoveryTimeoutSec) ||
      formDiscoveryTimeoutSec < 1 ||
      formDiscoveryTimeoutSec > MAX_DISCOVERY_TIMEOUT_SEC
    ) {
      return `Discovery timeout must be between 1 and ${MAX_DISCOVERY_TIMEOUT_SEC} seconds.`;
    }
    if (
      !Number.isFinite(formCallTimeoutSec) ||
      formCallTimeoutSec < 1 ||
      formCallTimeoutSec > MAX_CALL_TIMEOUT_SEC
    ) {
      return `Call timeout must be between 1 and ${MAX_CALL_TIMEOUT_SEC} seconds.`;
    }
    if (secretRotationWarning && formAuthType !== 'none') {
      return 'Changing origin, auth type, or header name while a secret is saved requires entering a new secret or checking Clear secret.';
    }
    return null;
  }

  async function saveUpstream(testAfterSave: boolean): Promise<void> {
    if (saving) return;
    formError = validateForm();
    if (formError) return;

    saving = true;
    const slug = formSlug.trim();
    const payload = {
      slug,
      displayName: formDisplayName.trim(),
      url: formUrl.trim(),
      enabled: formEnabled,
      authType: formAuthType,
      authHeaderName: formAuthType === 'custom_header' ? formAuthHeaderName.trim() : null,
      secretPlaintext:
        formAuthType !== 'none' && !formClearSecret && formSecretPlaintext.length > 0
          ? formSecretPlaintext
          : null,
      clearSecret: formAuthType === 'none' ? true : formClearSecret,
      toolPrefixMode: formToolPrefixMode,
      discoveryTimeoutSec: Math.round(formDiscoveryTimeoutSec),
      callTimeoutSec: Math.round(formCallTimeoutSec),
      attachToDefaultProfileOnCreate: formAttachToDefault
    };

    try {
      const saved = editingUpstream
        ? await api.updateUpstream(editingUpstream.slug, payload)
        : await api.createUpstream(payload);

      formSecretPlaintext = '';
      modalOpen = false;
      await consoleStore.refreshUpstreamsAndProfiles();

      if (testAfterSave) {
        await runRefresh(saved.slug, true);
      } else {
        consoleStore.pushToast(
          'success',
          editingUpstream ? `Updated upstream "${saved.slug}".` : `Added upstream "${saved.slug}".`
        );
      }
    } catch (err) {
      formError = extractErrorMessage(err);
    } finally {
      saving = false;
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
          `${afterSave ? 'Saved & connected' : 'Refreshed'} "${slug}": ${result.discoveredToolCount} tool${result.discoveredToolCount === 1 ? '' : 's'} (${result.latencyMs}ms).`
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
          placeholder="Search slug, name, or URL..."
          aria-label="Search upstreams"
          class="w-full rounded-lg border border-line bg-surface py-2 pl-9 pr-3 text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
        />
      </div>

      <div class="flex flex-wrap items-center gap-1 rounded-lg border border-line bg-surface p-1">
        {#each healthFilterOptions as opt (opt.value)}
          <button
            type="button"
            onclick={() => {
              healthFilter = opt.value;
            }}
            class={[
              'cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
              healthFilter === opt.value
                ? 'bg-accent/20 text-accent-bright'
                : 'text-ink-muted hover:text-ink'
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
          Register your first Streamable HTTP backend to begin aggregating tools.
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
          <thead class="border-b border-line bg-canvas/60 text-xs font-medium uppercase tracking-wider text-ink-dim">
            <tr>
              <th class="px-4 py-3">Upstream</th>
              <th class="px-4 py-3">Health</th>
              <th class="px-4 py-3">Auth</th>
              <th class="px-4 py-3 text-right">Tools</th>
              <th class="px-4 py-3">Timeouts</th>
              <th class="px-4 py-3">Checked</th>
              <th class="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each filteredUpstreams as item (item.id)}
              <tr class="transition-colors hover:bg-surface-elevated/60">
                <td class="px-4 py-3.5">
                  <div class="flex flex-col">
                    <div class="flex items-center gap-2">
                      <span class="font-medium text-ink">{item.displayName}</span>
                      <span class="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
                        {item.slug}
                      </span>
                    </div>
                    <span class="mt-0.5 max-w-xs truncate font-mono text-xs text-ink-dim" title={item.url}>
                      {item.url}
                    </span>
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
                  <div class="flex items-center gap-1.5">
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
                  </div>
                </td>
                <td class="px-4 py-3.5 text-right font-mono text-xs text-ink tabular-nums">
                  {item.discoveredToolCount}
                </td>
                <td class="px-4 py-3.5 font-mono text-xs text-ink-muted tabular-nums">
                  {item.discoveryTimeoutSec}s / {item.callTimeoutSec}s
                </td>
                <td class="px-4 py-3.5 text-xs text-ink-dim">
                  {formatRelativeTime(item.lastCheckedUtc)}
                </td>
                <td class="px-4 py-3.5">
                  <div class="flex items-center justify-end gap-1.5">
                    <button
                      type="button"
                      disabled={togglingSlug === item.slug}
                      onclick={() => toggleUpstream(item)}
                      class={[
                        'cursor-pointer rounded-md border px-2 py-1 text-[11px] font-medium transition-colors disabled:opacity-50',
                        item.enabled
                          ? 'border-line bg-canvas text-ink-muted hover:border-amber-500/40 hover:text-amber-300'
                          : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                      ]}
                    >
                      {item.enabled ? 'Pause' : 'Enable'}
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

{#if modalOpen}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      closeModal();
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget) closeModal();
    }}
    aria-labelledby="upstream-modal-title"
    class="m-auto w-full max-w-2xl rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <div>
        <h2 id="upstream-modal-title" class="text-base font-semibold text-ink">
          {editingUpstream ? `Edit upstream: ${editingUpstream.slug}` : 'Add Upstream'}
        </h2>
        <p class="mt-0.5 text-xs text-ink-muted">
          Secrets are encrypted with AES-256-GCM and never returned after save.
        </p>
      </div>
      <button
        type="button"
        onclick={closeModal}
        aria-label="Close modal"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <form
      onsubmit={(e) => {
        e.preventDefault();
        void saveUpstream(false);
      }}
      class="muara-scroll max-h-[75vh] space-y-4 overflow-y-auto px-6 py-5"
    >
      {#if formError}
        <div
          role="alert"
          class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
        >
          {formError}
        </div>
      {/if}

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div>
          <label for="up-slug" class="block text-xs font-medium text-ink-muted">Slug</label>
          <input
            id="up-slug"
            type="text"
            bind:value={formSlug}
            disabled={editingUpstream !== null}
            placeholder="vaultra"
            required
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none disabled:opacity-60"
          />
          <p class="mt-1 text-[11px] text-ink-dim">Lowercase letters, digits, "-" or "_"</p>
        </div>

        <div>
          <label for="up-name" class="block text-xs font-medium text-ink-muted">Display name</label>
          <input
            id="up-name"
            type="text"
            bind:value={formDisplayName}
            placeholder="Vaultra Memory"
            required
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
          />
        </div>
      </div>

      <div>
        <label for="up-url" class="block text-xs font-medium text-ink-muted">Endpoint URL</label>
        <input
          id="up-url"
          type="url"
          bind:value={formUrl}
          placeholder="http://127.0.0.1:8101/mcp"
          required
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
        />
      </div>

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div>
          <label for="up-auth-type" class="block text-xs font-medium text-ink-muted">Auth mode</label>
          <select
            id="up-auth-type"
            bind:value={formAuthType}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
          >
            {#each AUTH_TYPE_OPTIONS as opt (opt.value)}
              <option value={opt.value}>{opt.label}</option>
            {/each}
          </select>
        </div>

        <div>
          <label for="up-prefix-mode" class="block text-xs font-medium text-ink-muted">
            Tool prefix mode
          </label>
          <select
            id="up-prefix-mode"
            bind:value={formToolPrefixMode}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
          >
            {#each TOOL_PREFIX_MODE_OPTIONS as opt (opt.value)}
              <option value={opt.value}>{opt.label}</option>
            {/each}
          </select>
        </div>
      </div>

      {#if formAuthType === 'custom_header'}
        <div>
          <label for="up-auth-header" class="block text-xs font-medium text-ink-muted">
            Custom header name
          </label>
          <input
            id="up-auth-header"
            type="text"
            bind:value={formAuthHeaderName}
            placeholder="X-API-Key"
            required
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
          />
        </div>
      {/if}

      {#if formAuthType !== 'none'}
        <div class="space-y-2.5 rounded-lg border border-line bg-canvas/50 p-4">
          <div class="flex items-center justify-between gap-2">
            <label for="up-secret" class="block text-xs font-medium text-ink-muted">
              Secret (write-only)
            </label>
            {#if editingUpstream?.hasSecret}
              <span class="text-[11px] text-emerald-300">Encrypted secret currently stored</span>
            {/if}
          </div>
          <input
            id="up-secret"
            type="password"
            bind:value={formSecretPlaintext}
            disabled={formClearSecret}
            autocomplete="new-password"
            placeholder={editingUpstream?.hasSecret
              ? 'Leave blank to keep existing secret'
              : 'Paste bearer token or header secret'}
            class="w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none disabled:opacity-50"
          />
          {#if editingUpstream?.hasSecret}
            <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-muted">
              <input
                type="checkbox"
                bind:checked={formClearSecret}
                class="h-4 w-4 rounded border-line bg-canvas accent-rose-500"
              />
              Clear stored secret on save
            </label>
          {/if}
        </div>
      {/if}

      {#if secretRotationWarning}
        <div
          role="alert"
          class="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
        >
          <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>
            {#if formAuthType === 'none'}
              Switching auth mode to None will clear the currently stored encrypted secret on save.
            {:else}
              Changing the upstream origin, auth mode, or header name while a secret is stored requires entering a new secret or checking Clear secret.
            {/if}
          </span>
        </div>
      {/if}

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div>
          <label for="up-disc-timeout" class="block text-xs font-medium text-ink-muted">
            Discovery timeout (sec)
          </label>
          <input
            id="up-disc-timeout"
            type="number"
            min="1"
            max={MAX_DISCOVERY_TIMEOUT_SEC}
            bind:value={formDiscoveryTimeoutSec}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink tabular-nums focus:border-accent focus:outline-none"
          />
        </div>
        <div>
          <label for="up-call-timeout" class="block text-xs font-medium text-ink-muted">
            Call timeout (sec)
          </label>
          <input
            id="up-call-timeout"
            type="number"
            min="1"
            max={MAX_CALL_TIMEOUT_SEC}
            bind:value={formCallTimeoutSec}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink tabular-nums focus:border-accent focus:outline-none"
          />
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-5 pt-1">
        <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
          <input
            type="checkbox"
            bind:checked={formEnabled}
            class="h-4 w-4 rounded border-line bg-canvas accent-sky-500"
          />
          Enabled
        </label>

        {#if !editingUpstream}
          <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
            <input
              type="checkbox"
              bind:checked={formAttachToDefault}
              class="h-4 w-4 rounded border-line bg-canvas accent-sky-500"
            />
            Attach to default profile on create
          </label>
        {/if}
      </div>

      <div class="flex flex-wrap items-center justify-end gap-2.5 border-t border-line pt-4">
        <button
          type="button"
          disabled={saving}
          onclick={closeModal}
          class="cursor-pointer rounded-lg border border-line bg-transparent px-4 py-2 text-sm font-medium text-ink-muted hover:text-ink disabled:opacity-50"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={saving}
          class="cursor-pointer rounded-lg border border-line-strong bg-surface-elevated px-4 py-2 text-sm font-medium text-ink hover:bg-zinc-700 disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save'}
        </button>
        <button
          type="button"
          disabled={saving}
          onclick={() => saveUpstream(true)}
          class="cursor-pointer rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-accent-bright disabled:opacity-50"
        >
          {saving ? 'Working...' : 'Save & Test Connection'}
        </button>
      </div>
    </form>
  </dialog>
{/if}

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
