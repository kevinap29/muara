<script lang="ts">
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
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
    TOOL_PREFIX_MODE_OPTIONS,
    TRANSPORT_TYPE_OPTIONS
  } from '../constants';
  import {
    copyToClipboard,
    extractErrorMessage,
    formatDateTime,
    formatRelativeTime,
    getHealthBadgeClasses,
    getHealthDotClasses,
    getHealthLabel,
    getTransportBadgeClasses,
    getTransportLabel,
    isSameOriginUrl,
    isValidHeaderName,
    isValidSlug
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type {
    AuthType,
    HealthState,
    ToolPrefixMode,
    TransportType,
    UpstreamDto,
    UpstreamToolsResponseDto,
    UpsertUpstreamRequest
  } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  interface ArgRow {
    id: number;
    value: string;
  }

  interface EnvRow {
    id: number;
    key: string;
    value: string;
  }

  let nextRowId = 1;

  function createArgRow(value = ''): ArgRow {
    return { id: nextRowId++, value };
  }

  function createEnvRow(key = '', value = ''): EnvRow {
    return { id: nextRowId++, key, value };
  }

  function normalizeArgs(rows: ArgRow[]): string[] {
    return rows.map((row) => row.value.trim()).filter((value) => value.length > 0);
  }

  function buildEnvMap(rows: EnvRow[]): Record<string, string> {
    const map: Record<string, string> = {};
    for (const row of rows) {
      const key = row.key.trim();
      if (key.length > 0) {
        map[key] = row.value;
      }
    }
    return map;
  }

  function formatStdioSummary(item: UpstreamDto): string {
    const command = item.stdioCommand?.trim() || 'stdio';
    const args = item.stdioArgs ?? [];
    return args.length > 0 ? `${command} ${args.join(' ')}` : command;
  }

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
  let formTransportType = $state<TransportType>('streamable_http');
  let formUrl = $state('');
  let formStdioCommand = $state('');
  let formStdioWorkingDir = $state('');
  let formArgs = $state<ArgRow[]>([]);
  let formEnvRows = $state<EnvRow[]>([]);
  let formSecretEnvRows = $state<EnvRow[]>([]);
  let formClearEnvSecrets = $state(false);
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

  let inspectorUpstream = $state.raw<UpstreamDto | null>(null);
  let inspectorData = $state.raw<UpstreamToolsResponseDto | null>(null);
  let inspectorLoading = $state(false);
  let inspectorError = $state<string | null>(null);
  let inspectorSearch = $state('');
  let inspectorCopiedName = $state<string | null>(null);
  let inspectorAbort: AbortController | null = null;
  let inspectorCopyTimer: number | null = null;

  $effect(() => {
    return () => {
      inspectorAbort?.abort();
      inspectorAbort = null;
      if (inspectorCopyTimer !== null) {
        window.clearTimeout(inspectorCopyTimer);
        inspectorCopyTimer = null;
      }
    };
  });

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

  const allowStdioUpstreams = $derived(consoleStore.capabilities?.allowStdioUpstreams === true);
  const allowedStdioCommands = $derived(
    Array.from(new Set((consoleStore.capabilities?.allowedStdioCommands ?? []).filter(Boolean)))
  );
  const stdioRadioDisabled = $derived(
    !allowStdioUpstreams && editingUpstream?.transportType !== 'stdio'
  );
  const transportOptions = $derived(
    TRANSPORT_TYPE_OPTIONS.map((opt) => ({
      ...opt,
      disabled: opt.value === 'stdio' && stdioRadioDisabled
    }))
  );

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

  const inspectorHealthState = $derived(
    inspectorData?.healthState ?? inspectorUpstream?.healthState ?? 'unknown'
  );
  const inspectorLastChecked = $derived(
    inspectorData?.lastCheckedUtc ?? inspectorUpstream?.lastCheckedUtc ?? null
  );
  const inspectorTools = $derived(inspectorData?.tools ?? []);
  const filteredInspectorTools = $derived.by(() => {
    const q = inspectorSearch.trim().toLowerCase();
    if (!q) return inspectorTools;
    return inspectorTools.filter(
      (tool) =>
        tool.name.toLowerCase().includes(q) ||
        (tool.description ?? '').toLowerCase().includes(q)
    );
  });

  const secretRotationWarning = $derived.by(() => {
    if (!editingUpstream || !editingUpstream.hasSecret) return false;
    if (formSecretPlaintext.length > 0 || formClearSecret) return false;
    if (formTransportType === 'stdio') return true;
    if (formAuthType === 'none') return true;
    const originChanged = !isSameOriginUrl(editingUpstream.url, formUrl.trim());
    const authTypeChanged = editingUpstream.authType !== formAuthType;
    const existingHeader = (editingUpstream.authHeaderName ?? '').trim().toLowerCase();
    const nextHeader = formAuthType === 'custom_header' ? formAuthHeaderName.trim().toLowerCase() : '';
    const headerChanged = existingHeader !== nextHeader;
    return originChanged || authTypeChanged || headerChanged;
  });

  const envSecretRotationWarning = $derived.by(() => {
    if (!editingUpstream || !editingUpstream.hasEnvSecrets) return false;
    if (formClearEnvSecrets) return false;
    const hasNewSecretEnv = formSecretEnvRows.some(
      (row) => row.key.trim().length > 0 && row.value.length > 0
    );
    if (hasNewSecretEnv) return false;
    if (formTransportType === 'streamable_http') return true;

    const prevCommand = (editingUpstream.stdioCommand ?? '').trim();
    const nextCommand = formStdioCommand.trim();
    const prevWorkingDir = (editingUpstream.stdioWorkingDir ?? '').trim();
    const nextWorkingDir = formStdioWorkingDir.trim();
    const prevArgs = editingUpstream.stdioArgs ?? [];
    const nextArgs = normalizeArgs(formArgs);
    const argsChanged =
      prevArgs.length !== nextArgs.length || prevArgs.some((value, idx) => value !== nextArgs[idx]);
    return prevCommand !== nextCommand || prevWorkingDir !== nextWorkingDir || argsChanged;
  });

  function clearFormSecrets(): void {
    formSecretPlaintext = '';
    formSecretEnvRows = [];
    formClearSecret = false;
    formClearEnvSecrets = false;
  }

  function addArgRow(): void {
    formArgs = [...formArgs, createArgRow()];
  }

  function removeArgRow(id: number): void {
    formArgs = formArgs.filter((row) => row.id !== id);
  }

  function addEnvRow(): void {
    formEnvRows = [...formEnvRows, createEnvRow()];
  }

  function removeEnvRow(id: number): void {
    formEnvRows = formEnvRows.filter((row) => row.id !== id);
  }

  function addSecretEnvRow(): void {
    formSecretEnvRows = [...formSecretEnvRows, createEnvRow()];
  }

  function removeSecretEnvRow(id: number): void {
    formSecretEnvRows = formSecretEnvRows.filter((row) => row.id !== id);
  }

  function openCreateModal(): void {
    editingUpstream = null;
    formSlug = '';
    formDisplayName = '';
    formTransportType = 'streamable_http';
    formUrl = '';
    formStdioCommand = '';
    formStdioWorkingDir = '';
    formArgs = [];
    formEnvRows = [];
    formEnabled = true;
    formAuthType = 'none';
    formAuthHeaderName = '';
    clearFormSecrets();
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
    formTransportType = item.transportType === 'stdio' ? 'stdio' : 'streamable_http';
    formUrl = item.url;
    formStdioCommand = item.stdioCommand ?? '';
    formStdioWorkingDir = item.stdioWorkingDir ?? '';
    formArgs = (item.stdioArgs ?? []).map((arg) => createArgRow(arg));
    formEnvRows = Object.entries(item.stdioEnv ?? {}).map(([key, value]) => createEnvRow(key, value));
    formEnabled = item.enabled;
    formAuthType = item.authType;
    formAuthHeaderName = item.authHeaderName ?? '';
    clearFormSecrets();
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
    clearFormSecrets();
    formError = null;
  }

  function validateEnvRows(rows: EnvRow[], label: string, requireValue: boolean): string | null {
    const seen: Record<string, true> = Object.create(null) as Record<string, true>;
    for (const row of rows) {
      const key = row.key.trim();
      if (!key && !row.value) continue;
      if (!key) {
        return `Each ${label} requires a variable name.`;
      }
      if (requireValue && row.value.length === 0) {
        return `Secret environment variable "${key}" requires a value.`;
      }
      if (seen[key]) {
        return `Duplicate ${label} name "${key}".`;
      }
      seen[key] = true;
    }
    return null;
  }

  function validateForm(): string | null {
    const slug = formSlug.trim();
    if (!editingUpstream && !isValidSlug(slug)) {
      return 'Slug must be 1–64 lowercase alphanumeric characters, "-" or "_", starting with a letter or digit.';
    }
    if (!formDisplayName.trim()) {
      return 'Display name is required.';
    }

    if (formTransportType === 'stdio') {
      if (!allowStdioUpstreams && editingUpstream?.transportType !== 'stdio') {
        return 'stdio upstreams are disabled. Set Muara__Security__AllowStdioUpstreams=true to enable them.';
      }
      if (!formStdioCommand.trim()) {
        return 'Command is required for stdio upstreams.';
      }
      const envError = validateEnvRows(formEnvRows, 'environment variable', false);
      if (envError) return envError;
      if (!formClearEnvSecrets) {
        const secretEnvError = validateEnvRows(
          formSecretEnvRows,
          'secret environment variable',
          true
        );
        if (secretEnvError) return secretEnvError;
      }
      if (envSecretRotationWarning) {
        return 'Changing command, arguments, or working directory while encrypted env secrets exist requires entering new secret env vars or checking Clear stored env secrets.';
      }
    } else {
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
        secretRotationWarning &&
        editingUpstream?.transportType !== 'stdio' &&
        formAuthType !== 'none'
      ) {
        return 'Changing origin, auth type, or header name while a secret is saved requires entering a new secret or checking Clear secret.';
      }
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
    return null;
  }

  async function saveUpstream(testAfterSave: boolean): Promise<void> {
    if (saving) return;
    formError = validateForm();
    if (formError) return;

    saving = true;
    const isEdit = editingUpstream !== null;
    const slug = formSlug.trim();
    const secretEnvMap = formClearEnvSecrets ? {} : buildEnvMap(formSecretEnvRows);

    const payload: UpsertUpstreamRequest =
      formTransportType === 'stdio'
        ? {
            slug,
            displayName: formDisplayName.trim(),
            url: '',
            transportType: 'stdio',
            stdioCommand: formStdioCommand.trim(),
            stdioArgs: normalizeArgs(formArgs),
            stdioWorkingDir: formStdioWorkingDir.trim() || null,
            stdioEnv: buildEnvMap(formEnvRows),
            ...(Object.keys(secretEnvMap).length > 0 ? { stdioSecretEnv: secretEnvMap } : {}),
            clearEnvSecrets: formClearEnvSecrets,
            enabled: formEnabled,
            authType: 'none',
            authHeaderName: null,
            secretPlaintext: null,
            clearSecret: editingUpstream?.hasSecret ? true : false,
            toolPrefixMode: formToolPrefixMode,
            discoveryTimeoutSec: Math.round(formDiscoveryTimeoutSec),
            callTimeoutSec: Math.round(formCallTimeoutSec),
            attachToDefaultProfileOnCreate: formAttachToDefault
          }
        : {
            slug,
            displayName: formDisplayName.trim(),
            url: formUrl.trim(),
            transportType: 'streamable_http',
            stdioCommand: null,
            stdioArgs: null,
            stdioWorkingDir: null,
            stdioEnv: null,
            clearEnvSecrets: editingUpstream?.hasEnvSecrets ? true : false,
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

      clearFormSecrets();
      modalOpen = false;
      await consoleStore.refreshUpstreamsAndProfiles();

      if (testAfterSave) {
        await runRefresh(saved.slug, true);
      } else {
        consoleStore.pushToast(
          'success',
          isEdit ? `Updated upstream "${saved.slug}".` : `Added upstream "${saved.slug}".`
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

  function formatSchemaJson(raw: string): string {
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }

  function openToolInspector(item: UpstreamDto): void {
    inspectorUpstream = item;
    inspectorData = null;
    inspectorError = null;
    inspectorSearch = '';
    inspectorCopiedName = null;
    void loadInspectorTools(item);
  }

  async function loadInspectorTools(item: UpstreamDto): Promise<void> {
    inspectorAbort?.abort();
    const controller = new AbortController();
    inspectorAbort = controller;
    inspectorLoading = true;
    inspectorError = null;

    try {
      const response = await api.getUpstreamTools(item.id || item.slug, controller.signal);
      if (controller.signal.aborted) return;
      inspectorData = response;
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      inspectorError = extractErrorMessage(err);
    } finally {
      if (!controller.signal.aborted) {
        inspectorLoading = false;
      }
    }
  }

  function closeToolInspector(): void {
    inspectorAbort?.abort();
    inspectorAbort = null;
    if (inspectorCopyTimer !== null) {
      window.clearTimeout(inspectorCopyTimer);
      inspectorCopyTimer = null;
    }
    inspectorUpstream = null;
    inspectorData = null;
    inspectorError = null;
    inspectorSearch = '';
    inspectorCopiedName = null;
    inspectorLoading = false;
  }

  async function copyToolName(name: string): Promise<void> {
    const ok = await copyToClipboard(name);
    if (!ok) return;
    inspectorCopiedName = name;
    if (inspectorCopyTimer !== null) window.clearTimeout(inspectorCopyTimer);
    inspectorCopyTimer = window.setTimeout(() => {
      inspectorCopiedName = null;
      inspectorCopyTimer = null;
    }, 1800);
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
          <thead class="border-b border-line bg-canvas/60 text-xs font-medium text-ink-dim">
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
                    onclick={() => openToolInspector(item)}
                    title="Inspect discovered tools"
                    aria-label={`Inspect ${item.discoveredToolCount} discovered tool${item.discoveredToolCount === 1 ? '' : 's'} for ${item.displayName}`}
                    class={[
                      'inline-flex cursor-pointer items-center justify-end rounded px-1.5 py-0.5 font-mono text-xs tabular-nums transition-colors hover:bg-accent/15 hover:text-accent-bright',
                      item.discoveredToolCount > 0
                        ? 'text-ink underline decoration-line-strong underline-offset-4 hover:decoration-accent-bright'
                        : 'text-ink-dim'
                    ]}
                  >
                    {item.discoveredToolCount}
                  </button>
                </td>
                <td class="px-4 py-3.5 font-mono text-xs text-ink-muted tabular-nums">
                  {item.discoveryTimeoutSec}s / {item.callTimeoutSec}s
                </td>
                <td class="px-4 py-3.5 text-xs text-ink-dim" title={formatDateTime(item.lastCheckedUtc)}>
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

      <fieldset class="space-y-2">
        <legend class="text-xs font-medium text-ink-muted">Transport</legend>
        <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {#each transportOptions as opt (opt.value)}
            <label
              class={[
                'flex items-start gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-colors',
                formTransportType === opt.value
                  ? 'border-accent/60 bg-accent/10 text-ink'
                  : 'border-line bg-canvas text-ink-muted hover:border-line-strong',
                opt.disabled ? 'cursor-not-allowed opacity-55' : 'cursor-pointer'
              ]}
            >
              <input
                type="radio"
                name="upstream-transport"
                value={opt.value}
                bind:group={formTransportType}
                disabled={opt.disabled}
                class="mt-0.5 h-4 w-4 accent-sky-500"
              />
              <span class="min-w-0">
                <span class="block text-xs font-semibold text-ink">{opt.label}</span>
                <span class="block text-[11px] text-ink-dim">{opt.description}</span>
              </span>
            </label>
          {/each}
        </div>
        {#if consoleStore.capabilities === null}
          <p class="text-[11px] text-amber-300/90">
            Server capabilities unavailable; stdio creation is disabled until reloaded.
          </p>
        {:else if !allowStdioUpstreams}
          <p class="text-[11px] text-amber-300/90">
            stdio upstreams are disabled on this server. Set
            <code class="font-mono text-amber-200">Muara__Security__AllowStdioUpstreams=true</code>
            to spawn local subprocesses.
          </p>
        {/if}
      </fieldset>

      {#if formTransportType === 'stdio'}
        <div class="space-y-4 rounded-lg border border-line bg-canvas/40 p-4">
          <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label for="up-stdio-command" class="block text-xs font-medium text-ink-muted">
                Command
              </label>
              <input
                id="up-stdio-command"
                type="text"
                bind:value={formStdioCommand}
                placeholder="npx"
                required
                class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
              />
              {#if allowedStdioCommands.length > 0}
                <p class="mt-1 text-[11px] text-ink-dim">
                  Allowlisted:
                  {#each allowedStdioCommands as cmd, i (cmd)}
                    <code class="font-mono text-ink-muted">{cmd}</code>{i < allowedStdioCommands.length - 1 ? ', ' : ''}
                  {/each}
                </p>
              {:else}
                <p class="mt-1 text-[11px] text-amber-300/90">
                  Allowlist is empty (fail-closed). Set
                  <code class="font-mono text-amber-200">Muara__Security__AllowedStdioCommands</code>.
                </p>
              {/if}
            </div>

            <div>
              <label for="up-stdio-cwd" class="block text-xs font-medium text-ink-muted">
                Working directory (optional)
              </label>
              <input
                id="up-stdio-cwd"
                type="text"
                bind:value={formStdioWorkingDir}
                placeholder="/srv/tools/filesystem"
                class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
              />
            </div>
          </div>

          <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-ink-muted">Arguments</span>
              <button
                type="button"
                onclick={addArgRow}
                class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink-muted hover:border-accent/50 hover:text-accent-bright"
              >
                <Plus class="h-3 w-3" />
                Add argument
              </button>
            </div>
            {#if formArgs.length === 0}
              <p class="text-[11px] text-ink-dim">No command arguments configured.</p>
            {:else}
              <div class="space-y-2">
                {#each formArgs as row, i (row.id)}
                  <div class="flex items-center gap-2">
                    <input
                      type="text"
                      bind:value={row.value}
                      aria-label={`Argument ${i + 1}`}
                      placeholder={`arg-${i + 1}`}
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
                    />
                    <button
                      type="button"
                      onclick={() => removeArgRow(row.id)}
                      aria-label={`Remove argument ${i + 1}`}
                      class="shrink-0 cursor-pointer rounded-md border border-line bg-surface p-1.5 text-ink-muted hover:border-rose-500/50 hover:text-rose-400"
                    >
                      <Trash2 class="h-3.5 w-3.5" />
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          </div>

          <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-ink-muted">
                Environment variables (non-secret)
              </span>
              <button
                type="button"
                onclick={addEnvRow}
                class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink-muted hover:border-accent/50 hover:text-accent-bright"
              >
                <Plus class="h-3 w-3" />
                Add variable
              </button>
            </div>
            {#if formEnvRows.length === 0}
              <p class="text-[11px] text-ink-dim">
                Parent process environment is not inherited; add explicit non-secret variables if needed.
              </p>
            {:else}
              <div class="space-y-2">
                {#each formEnvRows as row, i (row.id)}
                  <div class="grid grid-cols-[1fr_1fr_auto] items-center gap-2">
                    <input
                      type="text"
                      bind:value={row.key}
                      aria-label={`Environment variable name ${i + 1}`}
                      placeholder="LOG_LEVEL"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
                    />
                    <input
                      type="text"
                      bind:value={row.value}
                      aria-label={`Environment variable value ${i + 1}`}
                      placeholder="info"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
                    />
                    <button
                      type="button"
                      onclick={() => removeEnvRow(row.id)}
                      aria-label={`Remove environment variable ${i + 1}`}
                      class="shrink-0 cursor-pointer rounded-md border border-line bg-surface p-1.5 text-ink-muted hover:border-rose-500/50 hover:text-rose-400"
                    >
                      <Trash2 class="h-3.5 w-3.5" />
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          </div>

          <div class="space-y-2.5 rounded-lg border border-line bg-surface/60 p-3.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-xs font-medium text-ink-muted">
                  Secret environment variables (write-only)
                </span>
                {#if editingUpstream?.hasEnvSecrets}
                  <span
                    title="HasEnvSecrets"
                    class="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300"
                  >
                    <ShieldCheck class="h-3 w-3" />
                    Encrypted env secrets
                  </span>
                {/if}
              </div>
              <button
                type="button"
                disabled={formClearEnvSecrets}
                onclick={addSecretEnvRow}
                class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-canvas px-2.5 py-1 text-[11px] font-medium text-ink-muted hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
              >
                <Plus class="h-3 w-3" />
                Add secret variable
              </button>
            </div>

            {#if formSecretEnvRows.length === 0}
              <p class="text-[11px] text-ink-dim">
                {editingUpstream?.hasEnvSecrets
                  ? 'Encrypted env secrets are stored and never returned. Add rows only to replace them.'
                  : 'Encrypted at rest with AES-256-GCM and cleared from memory after save.'}
              </p>
            {:else}
              <div class="space-y-2">
                {#each formSecretEnvRows as row, i (row.id)}
                  <div class="grid grid-cols-[1fr_1fr_auto] items-center gap-2">
                    <input
                      type="text"
                      bind:value={row.key}
                      disabled={formClearEnvSecrets}
                      aria-label={`Secret environment variable name ${i + 1}`}
                      placeholder="API_TOKEN"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none disabled:opacity-50"
                    />
                    <input
                      type="password"
                      bind:value={row.value}
                      disabled={formClearEnvSecrets}
                      autocomplete="new-password"
                      aria-label={`Secret environment variable value ${i + 1}`}
                      placeholder="Enter secret value"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none disabled:opacity-50"
                    />
                    <button
                      type="button"
                      disabled={formClearEnvSecrets}
                      onclick={() => removeSecretEnvRow(row.id)}
                      aria-label={`Remove secret environment variable ${i + 1}`}
                      class="shrink-0 cursor-pointer rounded-md border border-line bg-canvas p-1.5 text-ink-muted hover:border-rose-500/50 hover:text-rose-400 disabled:opacity-50"
                    >
                      <Trash2 class="h-3.5 w-3.5" />
                    </button>
                  </div>
                {/each}
              </div>
            {/if}

            {#if editingUpstream?.hasEnvSecrets}
              <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-muted">
                <input
                  type="checkbox"
                  bind:checked={formClearEnvSecrets}
                  class="h-4 w-4 rounded border-line bg-canvas accent-rose-500"
                />
                Clear stored env secrets
              </label>
            {/if}
          </div>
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
      {:else}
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
      {/if}

      {#if secretRotationWarning}
        <div
          role="alert"
          class="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
        >
          <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>
            {#if formTransportType === 'stdio'}
              Switching transport to stdio will clear the currently stored HTTP secret on save.
            {:else if formAuthType === 'none'}
              Switching auth mode to None will clear the currently stored encrypted secret on save.
            {:else}
              Changing the upstream origin, auth mode, or header name while a secret is stored requires entering a new secret or checking Clear secret.
            {/if}
          </span>
        </div>
      {/if}

      {#if envSecretRotationWarning}
        <div
          role="alert"
          class="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
        >
          <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>
            {#if formTransportType === 'streamable_http'}
              Switching transport to Streamable HTTP will clear the currently stored encrypted env secrets on save.
            {:else}
              Changing the command, arguments, or working directory while encrypted env secrets exist requires entering new secret env vars or checking Clear stored env secrets.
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

{#if inspectorUpstream}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      closeToolInspector();
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget) closeToolInspector();
    }}
    aria-labelledby="tool-inspector-title"
    class="m-auto w-full max-w-2xl rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
      <div class="min-w-0">
        <div class="flex flex-wrap items-center gap-2">
          <h2 id="tool-inspector-title" class="truncate text-base font-semibold text-ink">
            {inspectorUpstream.displayName}
          </h2>
          <span class="font-mono text-xs text-ink-dim">{inspectorUpstream.slug}</span>
        </div>
        <div class="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-ink-dim">
          <span class="inline-flex items-center gap-1.5 text-ink-muted">
            <span class={['h-1.5 w-1.5 rounded-full', getHealthDotClasses(inspectorHealthState)]}></span>
            {getHealthLabel(inspectorHealthState)}
          </span>
          <span>·</span>
          <span class="font-mono tabular-nums">
            {inspectorLoading && inspectorData === null
              ? `${inspectorUpstream.discoveredToolCount} cached`
              : `${inspectorTools.length} tool${inspectorTools.length === 1 ? '' : 's'}`}
          </span>
          <span>·</span>
          <span title={formatDateTime(inspectorLastChecked)}>
            Checked {formatRelativeTime(inspectorLastChecked)}
          </span>
        </div>
      </div>
      <button
        type="button"
        onclick={closeToolInspector}
        aria-label="Close tool inspector"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    {#if !inspectorLoading && !inspectorError && inspectorTools.length > 5}
      <div class="border-b border-line bg-canvas/40 px-6 py-3">
        <div class="relative">
          <Search class="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-dim" />
          <input
            type="search"
            bind:value={inspectorSearch}
            placeholder="Filter tools by name or description..."
            aria-label="Filter discovered tools"
            class="w-full rounded-lg border border-line bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
          />
        </div>
      </div>
    {/if}

    <div class="muara-scroll max-h-[65vh] overflow-y-auto px-6 py-2">
      {#if inspectorLoading}
        <div class="py-12 text-center text-sm text-ink-dim">Loading discovered tools...</div>
      {:else if inspectorError}
        <div
          role="alert"
          class="my-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span>{inspectorError}</span>
          <button
            type="button"
            onclick={() => {
              if (inspectorUpstream) void loadInspectorTools(inspectorUpstream);
            }}
            class="cursor-pointer rounded-md border border-rose-500/40 px-2.5 py-1 font-medium text-rose-100 hover:bg-rose-500/20"
          >
            Retry
          </button>
        </div>
      {:else if inspectorTools.length === 0}
        <div class="py-12 text-center">
          <p class="text-sm text-ink-muted">No tools discovered for this upstream.</p>
          <p class="mt-1 text-xs text-ink-dim">
            {#if inspectorHealthState === 'paused'}
              Upstream is paused. Enable and refresh to discover tools.
            {:else if inspectorHealthState === 'offline'}
              Upstream is currently offline. Check connectivity and refresh.
            {:else}
              Refresh the upstream connection to update its cached tool snapshot.
            {/if}
          </p>
        </div>
      {:else if filteredInspectorTools.length === 0}
        <div class="py-10 text-center text-xs text-ink-dim">
          No tools match "{inspectorSearch.trim()}".
        </div>
      {:else}
        <ul class="divide-y divide-line">
          {#each filteredInspectorTools as tool (tool.name)}
            <li class="space-y-2 py-3.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex min-w-0 items-center gap-2">
                  <code class="truncate font-mono text-sm font-medium text-ink">{tool.name}</code>
                  <button
                    type="button"
                    onclick={() => copyToolName(tool.name)}
                    aria-label={`Copy tool name ${tool.name}`}
                    title="Copy tool name"
                    class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-ink-dim hover:bg-surface-elevated hover:text-ink"
                  >
                    {#if inspectorCopiedName === tool.name}
                      <Check class="h-3 w-3 text-emerald-400" />
                    {:else}
                      <Copy class="h-3 w-3" />
                    {/if}
                  </button>
                </div>

                {#if tool.readOnlyHint === true}
                  <span class="inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-emerald-300">
                    <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
                    read-only
                  </span>
                {/if}
              </div>

              {#if tool.description}
                <p class="text-xs leading-relaxed text-ink-muted">{tool.description}</p>
              {/if}

              {#if tool.inputSchemaJson || tool.inputSchemaTruncated}
                <details class="group pt-0.5">
                  <summary class="cursor-pointer select-none text-xs font-medium text-ink-dim transition-colors hover:text-accent-bright">
                    Input schema
                  </summary>
                  {#if tool.inputSchemaTruncated}
                    <p class="mt-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                      Schema preview truncated because it exceeds the inspection size limit.
                    </p>
                  {:else if tool.inputSchemaJson}
                    <pre class="muara-scroll mt-2 max-h-64 overflow-auto rounded-md border border-line bg-canvas p-3 font-mono text-[11px] leading-relaxed text-zinc-200">{formatSchemaJson(tool.inputSchemaJson)}</pre>
                  {/if}
                </details>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </div>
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
