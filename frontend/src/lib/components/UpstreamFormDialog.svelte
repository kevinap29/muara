<script lang="ts">
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import Plus from '@lucide/svelte/icons/plus';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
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
  import { modalLifecycle } from '../helpers/dialog';
  import {
    extractErrorMessage,
    extractFieldErrors,
    isSameOriginUrl,
    isValidHeaderName,
    isValidSlug
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type {
    AuthType,
    ToolPrefixMode,
    TransportType,
    UpstreamDto,
    UpsertUpstreamRequest
  } from '../types';

  interface Props {
    open: boolean;
    editingUpstream: UpstreamDto | null;
    onClose: () => void;
    onSaved: (slug: string, testAfterSave: boolean, isEdit: boolean) => Promise<void>;
  }

  let { open, editingUpstream, onClose, onSaved }: Props = $props();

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
  const createArgRow = (value = ''): ArgRow => ({ id: nextRowId++, value });
  const createEnvRow = (key = '', value = ''): EnvRow => ({ id: nextRowId++, key, value });
  const normalizeArgs = (rows: ArgRow[]): string[] =>
    rows.map((row) => row.value.trim()).filter((value) => value.length > 0);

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

  let saving = $state(false);
  let formError = $state<string | null>(null);
  let fieldErrors = $state.raw<Record<string, string>>({});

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
  let formDiscoveryTimeoutSec = $state<number | null>(DEFAULT_DISCOVERY_TIMEOUT_SEC);
  let formCallTimeoutSec = $state<number | null>(DEFAULT_CALL_TIMEOUT_SEC);
  let formAttachToDefault = $state(true);

  $effect(() => {
    if (!open) return;
    const item = editingUpstream;
    if (item) {
      formSlug = item.slug;
      formDisplayName = item.displayName;
      formTransportType = item.transportType === 'stdio' ? 'stdio' : 'streamable_http';
      formUrl = item.url;
      formStdioCommand = item.stdioCommand ?? '';
      formStdioWorkingDir = item.stdioWorkingDir ?? '';
      formArgs = (item.stdioArgs ?? []).map((arg) => createArgRow(arg));
      formEnvRows = Object.entries(item.stdioEnv ?? {}).map(([key, value]) =>
        createEnvRow(key, value)
      );
      formEnabled = item.enabled;
      formAuthType = item.authType;
      formAuthHeaderName = item.authHeaderName ?? '';
      formToolPrefixMode = item.toolPrefixMode;
      formDiscoveryTimeoutSec = item.discoveryTimeoutSec;
      formCallTimeoutSec = item.callTimeoutSec;
      formAttachToDefault = true;
    } else {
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
      formToolPrefixMode = 'auto';
      formDiscoveryTimeoutSec = DEFAULT_DISCOVERY_TIMEOUT_SEC;
      formCallTimeoutSec = DEFAULT_CALL_TIMEOUT_SEC;
      formAttachToDefault = true;
    }
    clearFormSecrets();
    formError = null;
    fieldErrors = {};
  });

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

  const attachedProfiles = $derived.by(() => {
    const item = editingUpstream;
    if (!item) return [];
    return consoleStore.profiles.filter((p) => p.upstreamSlugs.includes(item.slug));
  });

  const secretRotationWarning = $derived.by(() => {
    if (!editingUpstream || !editingUpstream.hasSecret) return false;
    if (formSecretPlaintext.length > 0 || formClearSecret) return false;
    if (formTransportType === 'stdio') return true;
    if (formAuthType === 'none') return true;
    const originChanged = !isSameOriginUrl(editingUpstream.url, formUrl.trim());
    const authTypeChanged = editingUpstream.authType !== formAuthType;
    const existingHeader = (editingUpstream.authHeaderName ?? '').trim().toLowerCase();
    const nextHeader =
      formAuthType === 'custom_header' ? formAuthHeaderName.trim().toLowerCase() : '';
    return originChanged || authTypeChanged || existingHeader !== nextHeader;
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

  function closeModal(): void {
    if (saving) return;
    clearFormSecrets();
    formError = null;
    fieldErrors = {};
    onClose();
  }

  function fieldErr(key: string): string | undefined {
    return fieldErrors[key.toLowerCase()];
  }

  function validateEnvRows(rows: EnvRow[], label: string, requireValue: boolean): string | null {
    const seen: Record<string, true> = Object.create(null) as Record<string, true>;
    for (const row of rows) {
      const key = row.key.trim();
      if (!key && !row.value) continue;
      if (!key) return `Each ${label} requires a variable name.`;
      if (requireValue && row.value.length === 0) {
        return `Secret environment variable "${key}" requires a value.`;
      }
      if (seen[key]) return `Duplicate ${label} name "${key}".`;
      seen[key] = true;
    }
    return null;
  }

  function validateForm(): { message: string | null; errors: Record<string, string> } {
    const errors: Record<string, string> = {};
    let firstMessage: string | null = null;
    const setErr = (field: string, msg: string) => {
      errors[field] = msg;
      if (!firstMessage) firstMessage = msg;
    };

    const slug = formSlug.trim();
    if (!editingUpstream && !isValidSlug(slug)) {
      setErr(
        'slug',
        'Slug must be 1–64 lowercase alphanumeric characters, "-" or "_", starting with a letter or digit.'
      );
    }
    if (!formDisplayName.trim()) {
      setErr('displayname', 'Display name is required.');
    }

    if (formTransportType === 'stdio') {
      if (!allowStdioUpstreams && editingUpstream?.transportType !== 'stdio') {
        setErr(
          'stdiocommand',
          'stdio upstreams are disabled. Set Muara__Security__AllowStdioUpstreams=true to enable them.'
        );
      } else if (!formStdioCommand.trim()) {
        setErr('stdiocommand', 'Command is required for stdio upstreams.');
      }
      const envError = validateEnvRows(formEnvRows, 'environment variable', false);
      if (envError && !firstMessage) firstMessage = envError;
      if (!formClearEnvSecrets) {
        const secretEnvError = validateEnvRows(
          formSecretEnvRows,
          'secret environment variable',
          true
        );
        if (secretEnvError && !firstMessage) firstMessage = secretEnvError;
      }
      if (envSecretRotationWarning && !firstMessage) {
        firstMessage =
          'Changing command, arguments, or working directory while encrypted env secrets exist requires entering new secret env vars or checking Clear stored env secrets.';
      }
    } else {
      try {
        const parsed = new URL(formUrl.trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          setErr('url', 'URL must start with http:// or https://.');
        }
      } catch {
        setErr('url', 'Enter a valid absolute http:// or https:// URL.');
      }
      if (formAuthType === 'custom_header' && !isValidHeaderName(formAuthHeaderName)) {
        setErr('authheadername', 'Enter a valid HTTP header name (letters, digits, "-", "_").');
      }
      if (
        secretRotationWarning &&
        editingUpstream?.transportType !== 'stdio' &&
        formAuthType !== 'none' &&
        !firstMessage
      ) {
        firstMessage =
          'Changing origin, auth type, or header name while a secret is saved requires entering a new secret or checking Clear secret.';
      }
    }

    if (
      typeof formDiscoveryTimeoutSec !== 'number' ||
      !Number.isFinite(formDiscoveryTimeoutSec) ||
      formDiscoveryTimeoutSec < 1 ||
      formDiscoveryTimeoutSec > MAX_DISCOVERY_TIMEOUT_SEC
    ) {
      setErr(
        'discoverytimeoutsec',
        `Discovery timeout must be between 1 and ${MAX_DISCOVERY_TIMEOUT_SEC} seconds.`
      );
    }
    if (
      typeof formCallTimeoutSec !== 'number' ||
      !Number.isFinite(formCallTimeoutSec) ||
      formCallTimeoutSec < 1 ||
      formCallTimeoutSec > MAX_CALL_TIMEOUT_SEC
    ) {
      setErr(
        'calltimeoutsec',
        `Call timeout must be between 1 and ${MAX_CALL_TIMEOUT_SEC} seconds.`
      );
    }

    return { message: firstMessage, errors };
  }

  async function saveUpstream(testAfterSave: boolean): Promise<void> {
    if (saving) return;
    const validation = validateForm();
    fieldErrors = validation.errors;
    formError = validation.message;
    if (formError) return;

    const discTimeout = Math.round(formDiscoveryTimeoutSec as number);
    const callTimeout = Math.round(formCallTimeoutSec as number);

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
            discoveryTimeoutSec: discTimeout,
            callTimeoutSec: callTimeout,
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
            discoveryTimeoutSec: discTimeout,
            callTimeoutSec: callTimeout,
            attachToDefaultProfileOnCreate: formAttachToDefault
          };

    try {
      const saved = editingUpstream
        ? await api.updateUpstream(editingUpstream.slug, payload)
        : await api.createUpstream(payload);

      clearFormSecrets();
      fieldErrors = {};
      formError = null;
      await onSaved(saved.slug, testAfterSave, isEdit);
    } catch (err) {
      fieldErrors = extractFieldErrors(err);
      formError = extractErrorMessage(err);
    } finally {
      saving = false;
    }
  }
</script>

{#if open}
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
      novalidate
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
            aria-invalid={Boolean(fieldErr('slug'))}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-60"
          />
          {#if fieldErr('slug')}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErr('slug')}</p>
          {:else}
            <p class="mt-1 text-[11px] text-ink-dim">Lowercase letters, digits, "-" or "_"</p>
          {/if}
        </div>

        <div>
          <label for="up-name" class="block text-xs font-medium text-ink-muted">Display name</label>
          <input
            id="up-name"
            type="text"
            bind:value={formDisplayName}
            placeholder="Vaultra Memory"
            aria-invalid={Boolean(fieldErr('displayname'))}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
          />
          {#if fieldErr('displayname')}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErr('displayname')}</p>
          {/if}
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
                aria-invalid={Boolean(fieldErr('stdiocommand'))}
                class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent"
              />
              {#if fieldErr('stdiocommand')}
                <p class="mt-1 text-[11px] text-rose-300">{fieldErr('stdiocommand')}</p>
              {:else if allowedStdioCommands.length > 0}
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
                class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent"
              />
            </div>
          </div>

          <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-ink-muted">Arguments</span>
              <button
                type="button"
                onclick={() => {
                  formArgs = [...formArgs, createArgRow()];
                }}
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
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent"
                    />
                    <button
                      type="button"
                      onclick={() => {
                        formArgs = formArgs.filter((r) => r.id !== row.id);
                      }}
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
                onclick={() => {
                  formEnvRows = [...formEnvRows, createEnvRow()];
                }}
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
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent"
                    />
                    <input
                      type="text"
                      bind:value={row.value}
                      aria-label={`Environment variable value ${i + 1}`}
                      placeholder="info"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent"
                    />
                    <button
                      type="button"
                      onclick={() => {
                        formEnvRows = formEnvRows.filter((r) => r.id !== row.id);
                      }}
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
                onclick={() => {
                  formSecretEnvRows = [...formSecretEnvRows, createEnvRow()];
                }}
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
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-50"
                    />
                    <input
                      type="password"
                      bind:value={row.value}
                      disabled={formClearEnvSecrets}
                      autocomplete="new-password"
                      aria-label={`Secret environment variable value ${i + 1}`}
                      placeholder="Enter secret value"
                      class="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-50"
                    />
                    <button
                      type="button"
                      disabled={formClearEnvSecrets}
                      onclick={() => {
                        formSecretEnvRows = formSecretEnvRows.filter((r) => r.id !== row.id);
                      }}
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
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent"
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
            aria-invalid={Boolean(fieldErr('url'))}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent"
          />
          {#if fieldErr('url')}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErr('url')}</p>
          {/if}
        </div>

        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label for="up-auth-type" class="block text-xs font-medium text-ink-muted">Auth mode</label>
            <select
              id="up-auth-type"
              bind:value={formAuthType}
              class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent"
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
              class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent"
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
              aria-invalid={Boolean(fieldErr('authheadername'))}
              class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent"
            />
            {#if fieldErr('authheadername')}
              <p class="mt-1 text-[11px] text-rose-300">{fieldErr('authheadername')}</p>
            {/if}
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
              class="w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-50"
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
            aria-invalid={Boolean(fieldErr('discoverytimeoutsec'))}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink tabular-nums focus:border-accent"
          />
          {#if fieldErr('discoverytimeoutsec')}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErr('discoverytimeoutsec')}</p>
          {/if}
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
            aria-invalid={Boolean(fieldErr('calltimeoutsec'))}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink tabular-nums focus:border-accent"
          />
          {#if fieldErr('calltimeoutsec')}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErr('calltimeoutsec')}</p>
          {/if}
        </div>
      </div>

      {#if editingUpstream}
        <div class="rounded-lg border border-line bg-canvas/50 px-3.5 py-2.5 text-xs">
          <span class="block font-medium text-ink-muted">Attached profiles (read-only)</span>
          {#if attachedProfiles.length === 0}
            <p class="mt-1 text-[11px] text-ink-dim">Not currently attached to any profile.</p>
          {:else}
            <div class="mt-1.5 flex flex-wrap gap-1.5">
              {#each attachedProfiles as prof (prof.id)}
                <span
                  class="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[11px] text-ink-muted"
                  title={prof.endpointPath}
                >
                  {prof.slug}
                </span>
              {/each}
            </div>
          {/if}
        </div>
      {/if}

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
