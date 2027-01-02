<script lang="ts">
  import AlertCircle from '@lucide/svelte/icons/alert-circle';
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import Check from '@lucide/svelte/icons/check';
  import Clock from '@lucide/svelte/icons/clock';
  import Cpu from '@lucide/svelte/icons/cpu';
  import Lock from '@lucide/svelte/icons/lock';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import Save from '@lucide/svelte/icons/save';
  import ShieldAlert from '@lucide/svelte/icons/shield-alert';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import X from '@lucide/svelte/icons/x';
  import { MAX_REDIRECT_URI_PATTERNS } from '../constants';
  import { modalLifecycle } from '../helpers/dialog';
  import {
    areSettingValuesEqual,
    cloneSettingValue,
    formatSettingValueSummary,
    getReadOnlyCryptoNote,
    getReadOnlyGroup,
    getSettingMeta,
    isReadOnlyPresenceKey,
    parseIntegerDraft,
    validateIntegerSetting,
    validateRedirectUriPattern,
    validateRedirectUriPatterns
  } from '../helpers/settings';
  import { consoleStore } from '../state/console.svelte';
  import type {
    ReadOnlySecurityItemDto,
    SettingItemDto,
    SettingSource,
    SettingValue
  } from '../types';

  interface SettingRowVm {
    item: SettingItemDto;
    label: string;
    unit: string;
    isDirty: boolean;
    rowError: string | null;
    envWarning: string | null;
    canReset: boolean;
    isResettingThis: boolean;
    numberInputValue: string;
    boolValue: boolean;
    patterns: Array<{ value: string; invalid: boolean }>;
  }

  interface ReadOnlyRowVm {
    item: ReadOnlySecurityItemDto;
    group: string;
    cryptoNote: string | null;
    presenceKey: boolean;
  }

  interface SensitiveDiffVm {
    key: string;
    oldSummary: string;
    newSummary: string;
  }

  let draftOverrides = $state.raw<Record<string, SettingValue>>({});
  let rawNumberInputs = $state.raw<Record<string, string>>({});
  let patternDraftInput = $state('');
  let patternInputError = $state<string | null>(null);
  let sensitiveModalOpen = $state(false);
  let restartModalOpen = $state(false);

  $effect(() => {
    return () => {
      consoleStore.setSettingsDirtyCount(0);
    };
  });

  const settingsData = $derived(consoleStore.settings);
  const allSettings = $derived(settingsData?.settings ?? []);

  const readOnlyRows = $derived<ReadOnlyRowVm[]>(
    (settingsData?.readOnlySecurity ?? []).map((item) => ({
      item,
      group: getReadOnlyGroup(item.key),
      cryptoNote: getReadOnlyCryptoNote(item.key),
      presenceKey: isReadOnlyPresenceKey(item.key)
    }))
  );

  function toRowVm(item: SettingItemDto, errors: Record<string, string | null>): SettingRowVm {
    const meta = getSettingMeta(item.key);
    const dirty = isItemDirty(item);
    const rawErr = errors[item.key] ?? null;
    const patterns =
      item.valueType === 'string_array'
        ? getPatternList(item).map((pat) => ({
            value: pat,
            invalid: validateRedirectUriPattern(pat) !== null
          }))
        : [];
    return {
      item,
      label: meta.label,
      unit: meta.unit,
      isDirty: dirty,
      rowError: dirty ? rawErr : null,
      envWarning:
        !dirty && rawErr
          ? `Current ${item.source} value is outside writable UI bounds (${rawErr}).`
          : null,
      canReset: item.source === 'db',
      isResettingThis: consoleStore.settingsResettingKey === item.key,
      numberInputValue: item.valueType === 'int' ? getNumberInputValue(item) : '',
      boolValue: item.valueType === 'bool' ? Boolean(getDraftValue(item)) : false,
      patterns
    };
  }

  const runtimeProxyRows = $derived<SettingRowVm[]>(
    allSettings
      .filter((item) => item.category === 'proxy' && item.tier === 'live')
      .map((item) => toRowVm(item, rowErrors))
  );

  const authTtlRows = $derived<SettingRowVm[]>(
    allSettings
      .filter((item) => item.category === 'auth' && item.tier === 'live')
      .map((item) => toRowVm(item, rowErrors))
  );

  const sensitiveRows = $derived.by<SettingRowVm[]>(() => {
    const orderWeight = (valueType: SettingItemDto['valueType']): number => {
      if (valueType === 'bool') return 0;
      if (valueType === 'int') return 1;
      return 2;
    };
    return allSettings
      .filter((item) => item.tier === 'sensitive')
      .slice()
      .sort((a, b) => orderWeight(a.valueType) - orderWeight(b.valueType))
      .map((item) => toRowVm(item, rowErrors));
  });

  const restartRequiredRows = $derived<SettingRowVm[]>(
    allSettings
      .filter((item) => item.tier === 'restart')
      .map((item) => toRowVm(item, rowErrors))
  );

  function getDraftValue(item: SettingItemDto): SettingValue {
    if (item.key in draftOverrides) {
      return draftOverrides[item.key];
    }
    return item.value;
  }

  function getNumberInputValue(item: SettingItemDto): string {
    if (item.key in rawNumberInputs) {
      return rawNumberInputs[item.key];
    }
    return String(item.value);
  }

  function getPatternList(item: SettingItemDto): string[] {
    const val = getDraftValue(item);
    return Array.isArray(val) ? val : [];
  }

  function isItemDirty(item: SettingItemDto): boolean {
    if (item.valueType === 'int' && item.key in rawNumberInputs) {
      return rawNumberInputs[item.key].trim() !== String(item.value);
    }
    if (item.key in draftOverrides) {
      return !areSettingValuesEqual(draftOverrides[item.key], item.value);
    }
    return false;
  }

  function getItemError(item: SettingItemDto): string | null {
    if (item.valueType === 'int') {
      const raw = getNumberInputValue(item);
      return validateIntegerSetting(item, raw);
    }
    if (item.valueType === 'string_array') {
      return validateRedirectUriPatterns(getPatternList(item));
    }
    return null;
  }

  const rowErrors = $derived.by<Record<string, string | null>>(() => {
    const map: Record<string, string | null> = {};
    for (const item of allSettings) {
      map[item.key] = getItemError(item);
    }
    return map;
  });

  const dirtyItems = $derived.by(() => allSettings.filter((item) => isItemDirty(item)));
  const sensitiveDirtyDiffs = $derived<SensitiveDiffVm[]>(
    dirtyItems
      .filter((item) => item.sensitive)
      .map((item) => {
        const nextVal =
          item.valueType === 'int'
            ? (parseIntegerDraft(getNumberInputValue(item)) ?? item.value)
            : getDraftValue(item);
        return {
          key: item.key,
          oldSummary: formatSettingValueSummary(item.value),
          newSummary: formatSettingValueSummary(nextVal)
        };
      })
  );
  const nonSensitiveDirtyCount = $derived(dirtyItems.length - sensitiveDirtyDiffs.length);
  const hasSensitiveDirty = $derived(sensitiveDirtyDiffs.length > 0);
  const hasValidationErrors = $derived(
    dirtyItems.some((item) => Boolean(rowErrors[item.key]))
  );

  $effect(() => {
    consoleStore.setSettingsDirtyCount(dirtyItems.length);
  });

  function handleNumberInput(item: SettingItemDto, raw: string): void {
    const nextNumbers = { ...rawNumberInputs };
    const nextDrafts = { ...draftOverrides };
    const parsed = parseIntegerDraft(raw);

    if (parsed !== null && parsed === item.value && raw.trim() === String(item.value)) {
      delete nextNumbers[item.key];
      delete nextDrafts[item.key];
    } else {
      nextNumbers[item.key] = raw;
      if (parsed !== null) {
        nextDrafts[item.key] = parsed;
      } else {
        delete nextDrafts[item.key];
      }
    }

    rawNumberInputs = nextNumbers;
    draftOverrides = nextDrafts;
  }

  function handleToggleBool(item: SettingItemDto): void {
    const current = Boolean(getDraftValue(item));
    const nextVal = !current;
    const nextDrafts = { ...draftOverrides };
    if (nextVal === Boolean(item.value)) {
      delete nextDrafts[item.key];
    } else {
      nextDrafts[item.key] = nextVal;
    }
    draftOverrides = nextDrafts;
  }

  function updatePatternList(item: SettingItemDto, nextList: string[]): void {
    const nextDrafts = { ...draftOverrides };
    if (areSettingValuesEqual(nextList, item.value)) {
      delete nextDrafts[item.key];
    } else {
      nextDrafts[item.key] = nextList;
    }
    draftOverrides = nextDrafts;
  }

  function handleAddPattern(item: SettingItemDto): void {
    const validationErr = validateRedirectUriPattern(patternDraftInput);
    if (validationErr) {
      patternInputError = validationErr;
      return;
    }

    const trimmed = patternDraftInput.trim();
    const existing = getPatternList(item);
    if (existing.includes(trimmed)) {
      patternInputError = 'Pattern is already in the list.';
      return;
    }
    if (existing.length >= MAX_REDIRECT_URI_PATTERNS) {
      patternInputError = `AllowedRedirectUriPatterns cannot exceed ${MAX_REDIRECT_URI_PATTERNS} patterns.`;
      return;
    }

    patternDraftInput = '';
    patternInputError = null;
    updatePatternList(item, [...existing, trimmed]);
  }

  function handleRemovePattern(item: SettingItemDto, index: number): void {
    const existing = getPatternList(item);
    const nextList = existing.filter((_, idx) => idx !== index);
    patternInputError = null;
    updatePatternList(item, nextList);
  }

  function handleDiscardChanges(): void {
    draftOverrides = {};
    rawNumberInputs = {};
    patternDraftInput = '';
    patternInputError = null;
    sensitiveModalOpen = false;
    consoleStore.pushToast('warning', 'Discarded unsaved setting changes.');
  }

  function buildPendingUpdates(): Record<string, SettingValue> {
    const updates: Record<string, SettingValue> = {};
    for (const item of dirtyItems) {
      if (item.valueType === 'int') {
        const parsed = parseIntegerDraft(getNumberInputValue(item));
        if (parsed !== null) {
          updates[item.key] = parsed;
        }
      } else {
        updates[item.key] = cloneSettingValue(getDraftValue(item));
      }
    }
    return updates;
  }

  function requestSave(): void {
    if (consoleStore.settingsSaving || dirtyItems.length === 0) return;
    if (hasValidationErrors) {
      consoleStore.pushToast('error', 'Fix validation errors before saving.');
      return;
    }
    if (hasSensitiveDirty) {
      sensitiveModalOpen = true;
      return;
    }
    void commitSave(false);
  }

  async function commitSave(confirmSensitive: boolean): Promise<void> {
    if (consoleStore.settingsSaving || hasValidationErrors) return;
    const updates = buildPendingUpdates();
    if (Object.keys(updates).length === 0) return;

    const ok = await consoleStore.saveSettings(updates, confirmSensitive);
    if (ok) {
      sensitiveModalOpen = false;
      draftOverrides = {};
      rawNumberInputs = {};
      patternDraftInput = '';
      patternInputError = null;
    }
  }

  async function handleResetSetting(key: string): Promise<void> {
    const ok = await consoleStore.resetSetting(key);
    if (!ok) return;

    const nextDrafts = { ...draftOverrides };
    const nextNumbers = { ...rawNumberInputs };
    delete nextDrafts[key];
    delete nextNumbers[key];
    draftOverrides = nextDrafts;
    rawNumberInputs = nextNumbers;
    if (key === 'Auth.AllowedRedirectUriPatterns') {
      patternDraftInput = '';
      patternInputError = null;
    }
  }

  function closeSensitiveModal(): void {
    if (consoleStore.settingsSaving) return;
    sensitiveModalOpen = false;
  }

  function openRestartModal(): void {
    if (consoleStore.systemRestarting || consoleStore.settingsSaving || dirtyItems.length > 0) return;
    restartModalOpen = true;
  }

  function closeRestartModal(): void {
    if (consoleStore.systemRestarting) return;
    restartModalOpen = false;
  }

  function confirmRestartGateway(): void {
    restartModalOpen = false;
    void consoleStore.restartGateway();
  }

  function sourceBadgeClasses(source: SettingSource): string {
    if (source === 'db') {
      return 'border-accent bg-accent-soft/50 text-accent-bright';
    }
    if (source === 'env') {
      return 'border-amber-700 bg-amber-950/60 text-amber-300';
    }
    return 'border-line-strong bg-surface-elevated text-ink-muted';
  }
</script>

{#snippet settingRow(row: SettingRowVm)}
  <div
    class={[
      'flex flex-col gap-3 px-5 py-4 transition-colors lg:flex-row lg:items-start lg:justify-between',
      row.isDirty && 'bg-accent-soft/15'
    ]}
  >
    <div class="min-w-0 flex-1 space-y-1">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-sm font-medium text-ink">{row.label}</span>
        <span
          class={[
            'inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium',
            sourceBadgeClasses(row.item.source)
          ]}
        >
          {row.item.source}
        </span>
        {#if row.isDirty}
          <span
            class="rounded-full border border-accent bg-accent/20 px-2 py-0.5 font-mono text-[10px] font-medium text-accent-bright"
          >
            modified
          </span>
        {/if}
        {#if row.item.pendingRestart}
          <span
            class="rounded-full border border-amber-700 bg-amber-950/80 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-300"
          >
            Pending restart
          </span>
        {/if}
      </div>

      <p class="font-mono text-[11px] text-ink-dim">{row.item.key}</p>
      <p class="text-xs text-ink-muted">{row.item.description}</p>

      {#if row.item.valueType === 'int'}
        <p class="font-mono text-[11px] text-ink-dim tabular-nums">
          Valid range: {row.item.min}..{row.item.max}{row.unit ? ` ${row.unit}` : ''} · Effective default: {String(row.item.effectiveDefault)}
        </p>
      {:else if row.item.valueType === 'bool'}
        <p class="font-mono text-[11px] text-ink-dim">
          Effective default: {row.item.effectiveDefault ? 'enabled' : 'disabled'}
        </p>
      {:else}
        <p class="font-mono text-[11px] text-ink-dim">
          Allowed schemes: http:// or https:// · Bare wildcard "*" forbidden · Max {MAX_REDIRECT_URI_PATTERNS} patterns
        </p>
      {/if}

      {#if row.rowError}
        <div
          role="alert"
          class="mt-2 flex items-center gap-1.5 rounded-md border border-rose-700 bg-rose-950/50 px-2.5 py-1.5 text-xs text-rose-200"
        >
          <AlertCircle class="h-3.5 w-3.5 shrink-0 text-rose-400" />
          <span>{row.rowError}</span>
        </div>
      {:else if row.envWarning}
        <div
          class="mt-2 flex items-center gap-1.5 rounded-md border border-amber-700 bg-amber-950/35 px-2.5 py-1.5 text-xs text-amber-200"
        >
          <AlertTriangle class="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>{row.envWarning}</span>
        </div>
      {/if}
    </div>

    <div
      class={[
        'flex shrink-0 flex-col items-start gap-2 sm:flex-row lg:pt-0.5',
        row.item.valueType === 'string_array' ? 'sm:items-start' : 'sm:items-center'
      ]}
    >
      {#if row.item.valueType === 'int'}
        <div class="flex items-center gap-2">
          <input
            type="number"
            min={row.item.min ?? undefined}
            max={row.item.max ?? undefined}
            value={row.numberInputValue}
            aria-label={row.label}
            aria-invalid={Boolean(row.rowError)}
            disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
            oninput={(e) => handleNumberInput(row.item, e.currentTarget.value)}
            class={[
              'w-28 rounded-lg border bg-canvas px-3 py-1.5 font-mono text-xs text-ink tabular-nums focus:border-accent disabled:opacity-50',
              row.rowError ? 'border-rose-500' : 'border-line'
            ]}
          />
          {#if row.unit}
            <span class="w-14 font-mono text-[11px] text-ink-dim">{row.unit}</span>
          {/if}
        </div>
      {:else if row.item.valueType === 'bool'}
        <div class="flex items-center gap-2">
          <button
            type="button"
            role="switch"
            aria-checked={row.boolValue}
            aria-label={row.label}
            disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
            onclick={() => handleToggleBool(row.item)}
            class={[
              'relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50',
              row.boolValue ? 'border-accent bg-accent' : 'border-line-strong bg-canvas'
            ]}
          >
            <span
              class={[
                'inline-block h-4 w-4 transform rounded-full transition-transform',
                row.boolValue ? 'translate-x-6 bg-zinc-950' : 'translate-x-1 bg-zinc-400'
              ]}
            ></span>
          </button>
          <span
            class={[
              'w-16 font-mono text-xs',
              row.boolValue ? 'text-accent-bright' : 'text-ink-dim'
            ]}
          >
            {row.boolValue ? 'Enabled' : 'Disabled'}
          </span>
        </div>
      {:else}
        <div class="w-full max-w-md space-y-2">
          <div class="flex flex-wrap gap-1.5">
            {#each row.patterns as pat, idx (`${idx}:${pat.value}`)}
              <span
                class={[
                  'inline-flex items-center gap-1 rounded-md border px-2 py-1 font-mono text-[11px]',
                  pat.invalid
                    ? 'border-rose-700 bg-rose-950/60 text-rose-200'
                    : 'border-line bg-canvas text-ink-muted'
                ]}
              >
                <span class="max-w-[240px] truncate" title={pat.value}>{pat.value}</span>
                <button
                  type="button"
                  aria-label={`Remove pattern ${pat.value}`}
                  disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
                  onclick={() => handleRemovePattern(row.item, idx)}
                  class="cursor-pointer rounded p-0.5 text-ink-dim hover:bg-surface-elevated hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <X class="h-3 w-3" />
                </button>
              </span>
            {/each}
          </div>

          <div class="flex items-center gap-1.5">
            <input
              type="text"
              value={patternDraftInput}
              placeholder="http://127.0.0.1:3000/callback"
              aria-label="Add redirect URI pattern"
              aria-invalid={Boolean(patternInputError)}
              disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
              oninput={(e) => {
                patternDraftInput = e.currentTarget.value;
                if (patternInputError) patternInputError = null;
              }}
              onkeydown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleAddPattern(row.item);
                }
              }}
              class={[
                'min-w-0 flex-1 rounded-lg border bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-50',
                patternInputError ? 'border-rose-500' : 'border-line'
              ]}
            />
            <button
              type="button"
              disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
              onclick={() => handleAddPattern(row.item)}
              class="cursor-pointer rounded-lg border border-line-strong bg-surface-elevated px-2.5 py-1.5 text-xs font-medium text-ink transition-colors hover:border-accent hover:text-accent-bright disabled:cursor-not-allowed disabled:opacity-50"
            >
              Add
            </button>
          </div>

          {#if patternInputError}
            <p role="alert" class="flex items-center gap-1.5 text-[11px] text-rose-300">
              <AlertCircle class="h-3 w-3 shrink-0 text-rose-400" />
              <span>{patternInputError}</span>
            </p>
          {/if}
        </div>
      {/if}

      <button
        type="button"
        disabled={!row.canReset ||
          consoleStore.settingsSaving ||
          consoleStore.settingsResettingKey !== null ||
          consoleStore.systemRestarting}
        title={row.canReset
          ? 'Reset DB override back to env or default value'
          : 'Reset is only available for DB-overridden values'}
        onclick={() => void handleResetSetting(row.item.key)}
        class={[
          'inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors',
          row.canReset
            ? 'cursor-pointer border-line-strong bg-canvas text-ink-muted hover:border-accent hover:text-accent-bright disabled:cursor-not-allowed disabled:opacity-50'
            : 'cursor-not-allowed border-line bg-canvas/50 text-ink-dim opacity-45'
        ]}
      >
        {row.isResettingThis ? 'Resetting...' : 'Reset'}
      </button>
    </div>
  </div>
{/snippet}

<div class="space-y-5">
  {#if consoleStore.settingsLoading && !settingsData}
    <div class="space-y-4 animate-pulse">
      <div class="h-44 rounded-xl border border-line bg-surface p-5 space-y-3">
        <div class="h-3.5 w-44 rounded bg-surface-elevated"></div>
        <div class="h-3 w-full rounded bg-surface-elevated"></div>
        <div class="h-3 w-5/6 rounded bg-surface-elevated"></div>
        <div class="h-3 w-2/3 rounded bg-surface-elevated"></div>
      </div>
      <div class="h-44 rounded-xl border border-line bg-surface p-5 space-y-3">
        <div class="h-3.5 w-52 rounded bg-surface-elevated"></div>
        <div class="h-3 w-full rounded bg-surface-elevated"></div>
        <div class="h-3 w-4/5 rounded bg-surface-elevated"></div>
      </div>
    </div>
  {:else if !settingsData && consoleStore.settingsError}
    <div
      role="alert"
      class="flex flex-col justify-between gap-4 rounded-xl border border-rose-700 bg-rose-950/30 p-5 sm:flex-row sm:items-center"
    >
      <div class="flex items-start gap-3">
        <AlertCircle class="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
        <div class="space-y-1">
          <h2 class="text-sm font-semibold text-rose-200">Failed to load gateway settings</h2>
          <p class="text-xs text-rose-300">{consoleStore.settingsError}</p>
        </div>
      </div>
      <button
        type="button"
        onclick={() => void consoleStore.loadSettings()}
        class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border border-rose-700 bg-rose-950/80 px-3 py-1.5 text-xs font-medium text-rose-200 transition-colors hover:bg-rose-900/80"
      >
        <RefreshCw class="h-3.5 w-3.5" />
        Retry
      </button>
    </div>
  {:else if !settingsData}
    <div class="rounded-xl border border-line bg-surface px-6 py-12 text-center text-sm text-ink-dim">
      <p>Gateway settings have not loaded yet.</p>
      <button
        type="button"
        onclick={() => void consoleStore.loadSettings()}
        class="mt-3 inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line-strong bg-surface-elevated px-3.5 py-1.5 text-xs font-medium text-ink hover:border-accent hover:text-accent-bright"
      >
        <RefreshCw class="h-3.5 w-3.5" />
        Load settings
      </button>
    </div>
  {:else}
    <!-- Sticky Dirty Save Action Bar -->
    {#if dirtyItems.length > 0}
      <div
        role="region"
        aria-label="Pending settings changes"
        class="sticky top-[4.5rem] z-20 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-accent bg-accent-soft/55 px-4 py-3 shadow-xl backdrop-blur-md"
      >
        <div class="flex flex-wrap items-center gap-2.5">
          <span class="inline-flex h-2 w-2 rounded-full bg-accent-bright"></span>
          <span class="text-sm font-medium text-ink tabular-nums">
            Unsaved changes ({dirtyItems.length})
          </span>
          {#if hasSensitiveDirty}
            <span
              class="rounded-full border border-amber-700 bg-amber-950/80 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300"
            >
              Includes sensitive keys
            </span>
          {/if}
        </div>

        <div class="flex items-center gap-2">
          <button
            type="button"
            disabled={consoleStore.settingsSaving || consoleStore.systemRestarting}
            onclick={handleDiscardChanges}
            class="cursor-pointer rounded-lg border border-line-strong bg-canvas px-3 py-1.5 text-xs font-medium text-ink-muted transition-colors hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
          >
            Discard
          </button>
          <button
            type="button"
            disabled={hasValidationErrors || consoleStore.settingsSaving || consoleStore.systemRestarting}
            onclick={requestSave}
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-accent-bright disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Save class="h-3.5 w-3.5" />
            {consoleStore.settingsSaving ? 'Saving...' : 'Save Changes'}
          </button>
        </div>
      </div>
    {/if}

    <!-- Pending Restart Banner -->
    {#if settingsData.hasPendingRestart || consoleStore.systemRestarting}
      <div
        role="status"
        class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-700 bg-amber-950/40 px-4 py-3 text-xs text-amber-200"
      >
        <div class="flex items-start gap-2.5 sm:items-center">
          <RotateCcw
            class={[
              'mt-0.5 h-4 w-4 shrink-0 text-amber-400 sm:mt-0',
              consoleStore.systemRestarting && 'animate-spin'
            ]}
          />
          <div>
            {#if consoleStore.systemRestarting}
              <span class="font-semibold text-amber-100">Restarting Muara. </span>
              <span class="text-amber-200">
                {consoleStore.systemRestartPhase ?? 'Reloading gateway host in-process...'}
              </span>
            {:else}
              <span class="font-semibold text-amber-100">Restart required for session limits. </span>
              <span class="text-amber-200">
                Saved transport session limits differ from startup boot values.
              </span>
            {/if}
          </div>
        </div>
        <button
          type="button"
          disabled={consoleStore.systemRestarting || consoleStore.settingsSaving || dirtyItems.length > 0}
          title={dirtyItems.length > 0
            ? 'Save or discard unsaved settings before restarting Muara'
            : 'Restart Muara in-process to apply updated session limits'}
          onclick={openRestartModal}
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-amber-500/70 bg-amber-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-amber-300 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RotateCcw class={['h-3.5 w-3.5', consoleStore.systemRestarting && 'animate-spin']} />
          {consoleStore.systemRestarting ? 'Restarting...' : 'Restart Muara'}
        </button>
      </div>
    {/if}

    {#if consoleStore.settingsError}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-xl border border-rose-700 bg-rose-950/40 px-4 py-3 text-xs text-rose-200"
      >
        <AlertCircle class="h-4 w-4 shrink-0 text-rose-400" />
        <span>{consoleStore.settingsError}</span>
      </div>
    {/if}

    <!-- Section 1: Runtime Proxy -->
    <section class="overflow-hidden rounded-xl border border-line bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
        <div class="flex min-w-0 items-center gap-2.5">
          <SlidersHorizontal class="h-4 w-4 shrink-0 text-accent-bright" />
          <div class="min-w-0">
            <h2 class="text-sm font-semibold text-ink">Runtime Proxy</h2>
            <p class="text-xs text-ink-dim">
              Safe live-apply settings picked up immediately by upstream health probes, circuit breakers, and stdio shutdown.
            </p>
          </div>
        </div>
        <span
          class="rounded-full border border-emerald-700 bg-emerald-950/60 px-2.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300"
        >
          Live-apply
        </span>
      </div>
      <div class="divide-y divide-line">
        {#each runtimeProxyRows as row (row.item.key)}
          {@render settingRow(row)}
        {/each}
      </div>
    </section>

    <!-- Section 2: Auth & Session TTLs -->
    <section class="overflow-hidden rounded-xl border border-line bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
        <div class="flex min-w-0 items-center gap-2.5">
          <Clock class="h-4 w-4 shrink-0 text-accent-bright" />
          <div class="min-w-0">
            <h2 class="text-sm font-semibold text-ink">Auth &amp; Session TTLs</h2>
            <p class="text-xs text-ink-dim">
              Safe live-apply token and admin cookie lifetimes for newly issued credentials.
            </p>
          </div>
        </div>
        <span
          class="rounded-full border border-emerald-700 bg-emerald-950/60 px-2.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300"
        >
          Live-apply
        </span>
      </div>
      <div class="divide-y divide-line">
        {#each authTtlRows as row (row.item.key)}
          {@render settingRow(row)}
        {/each}
      </div>
    </section>

    <!-- Section 3: Dynamic Client Registration & Redirects -->
    <section class="overflow-hidden rounded-xl border border-line bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
        <div class="flex min-w-0 items-center gap-2.5">
          <ShieldAlert class="h-4 w-4 shrink-0 text-amber-400" />
          <div class="min-w-0">
            <h2 class="text-sm font-semibold text-ink">Dynamic Client Registration &amp; Redirects</h2>
            <p class="text-xs text-ink-dim">
              Controls RFC 7591 client registration exposure, quotas, and redirect URI allowlist patterns.
            </p>
          </div>
        </div>
        <span
          class="rounded-full border border-amber-700 bg-amber-950/60 px-2.5 py-0.5 font-mono text-[11px] font-medium text-amber-300"
        >
          Sensitive live-apply
        </span>
      </div>
      <div
        class="flex items-center gap-2 border-b border-line bg-amber-950/25 px-5 py-2.5 text-xs text-amber-200"
      >
        <AlertTriangle class="h-3.5 w-3.5 shrink-0 text-amber-400" />
        <span>Changes are logged to Live Audit and require confirmation.</span>
      </div>
      <div class="divide-y divide-line">
        {#each sensitiveRows as row (row.item.key)}
          {@render settingRow(row)}
        {/each}
      </div>
    </section>

    <!-- Section 4: Transport Session Limits -->
    <section class="overflow-hidden rounded-xl border border-line bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
        <div class="flex min-w-0 items-center gap-2.5">
          <Cpu class="h-4 w-4 shrink-0 text-amber-400" />
          <div class="min-w-0">
            <h2 class="text-sm font-semibold text-ink">Transport Session Limits</h2>
            <p class="text-xs text-ink-dim">
              IdleTrackingBackgroundService reads these bounds once at startup.
            </p>
          </div>
        </div>
        <span
          class="rounded-full border border-amber-700 bg-amber-950/60 px-2.5 py-0.5 font-mono text-[11px] font-medium text-amber-300"
        >
          Restart required
        </span>
      </div>
      <div class="divide-y divide-line">
        {#each restartRequiredRows as row (row.item.key)}
          {@render settingRow(row)}
        {/each}
      </div>
    </section>

    <!-- Section 5: Environment & Read-Only Security -->
    <section class="overflow-hidden rounded-xl border border-line bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-4">
        <div class="flex min-w-0 items-center gap-2.5">
          <Lock class="h-4 w-4 shrink-0 text-ink-muted" />
          <div class="min-w-0">
            <h2 class="text-sm font-semibold text-ink">Environment &amp; Read-Only Security</h2>
            <p class="text-xs text-ink-dim">
              Bootstrap host bindings and security invariants configured via environment variables or data-directory key file. Secret material is never exposed.
            </p>
          </div>
        </div>
        <span
          class="inline-flex items-center gap-1 rounded-full border border-line-strong bg-surface-elevated px-2.5 py-0.5 font-mono text-[11px] font-medium text-ink-muted"
        >
          <Lock class="h-3 w-3" />
          env-only
        </span>
      </div>

      {#if readOnlyRows.length === 0}
        <div class="px-5 py-8 text-center text-xs text-ink-dim">
          No read-only environment settings reported.
        </div>
      {:else}
        <div class="muara-scroll overflow-x-auto">
          <table class="w-full border-collapse text-left text-xs">
            <thead class="border-b border-line bg-canvas text-[11px] uppercase tracking-wider text-ink-dim">
              <tr>
                <th class="px-5 py-2.5 font-medium">Key</th>
                <th class="px-5 py-2.5 font-medium">Group</th>
                <th class="px-5 py-2.5 font-medium">Effective Value</th>
                <th class="px-5 py-2.5 text-right font-medium">Source</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-line">
              {#each readOnlyRows as row (row.item.key)}
                <tr class="hover:bg-surface-elevated/40">
                  <td class="whitespace-nowrap px-5 py-2.5 font-mono text-xs text-ink">
                    {row.item.key}
                  </td>
                  <td class="whitespace-nowrap px-5 py-2.5 text-xs text-ink-dim">
                    {row.group}
                  </td>
                  <td
                    class={[
                      'whitespace-nowrap px-5 py-2.5 font-mono text-xs tabular-nums',
                      row.presenceKey
                        ? row.item.value.startsWith('configured')
                          ? 'text-emerald-300'
                          : 'text-amber-300'
                        : 'text-ink-muted'
                    ]}
                  >
                    <span>{row.item.value}</span>
                    {#if row.cryptoNote}
                      <span class="ml-1.5 text-[11px] text-ink-dim">({row.cryptoNote})</span>
                    {/if}
                  </td>
                  <td class="whitespace-nowrap px-5 py-2.5 text-right">
                    <span
                      title={row.item.source === 'file'
                        ? 'Auto-generated key file in Muara data directory (read-only)'
                        : 'Environment-only setting (cannot be modified via Admin API)'}
                      class="inline-flex items-center gap-1 rounded-full border border-line-strong bg-canvas px-2 py-0.5 font-mono text-[10px] text-ink-dim"
                    >
                      <Lock class="h-2.5 w-2.5" />
                      <span>
                        {row.item.source === 'env'
                          ? 'env-only'
                          : row.item.source === 'file'
                            ? 'file'
                            : 'default'}
                      </span>
                    </span>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</div>

{#if sensitiveModalOpen}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      closeSensitiveModal();
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget) closeSensitiveModal();
    }}
    aria-labelledby="sensitive-confirm-title"
    class="m-auto w-full max-w-xl rounded-xl border border-line-strong bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-5 py-3.5">
      <div class="min-w-0">
        <h2 id="sensitive-confirm-title" class="truncate text-sm font-semibold text-ink">
          Confirm Sensitive Settings Change
        </h2>
        <p class="mt-0.5 truncate text-xs text-ink-dim">
          Requires explicit confirmation — logged to Live Audit
        </p>
      </div>
      <button
        type="button"
        disabled={consoleStore.settingsSaving}
        onclick={closeSensitiveModal}
        aria-label="Close confirmation modal"
        class="cursor-pointer rounded-md p-1.5 text-ink-muted transition-colors hover:bg-surface-elevated hover:text-ink disabled:opacity-50"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <div class="space-y-4 p-5">
      <div
        class="flex items-start gap-2.5 rounded-lg border border-amber-700 bg-amber-950/35 p-3 text-xs text-amber-200"
      >
        <ShieldAlert class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <p class="leading-relaxed">
          You are modifying security-sensitive Dynamic Client Registration or Redirect URI policy settings. This action is recorded in Live Audit with Admin Console attribution.
        </p>
      </div>

      <div class="overflow-hidden rounded-lg border border-line bg-canvas">
        <div
          class="border-b border-line bg-surface-elevated px-3.5 py-2 text-[11px] font-medium uppercase tracking-wider text-ink-dim"
        >
          Changed Sensitive Keys
        </div>
        <ul class="divide-y divide-line text-xs">
          {#each sensitiveDirtyDiffs as diff (diff.key)}
            <li class="flex flex-col gap-1 px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between">
              <span class="font-mono font-medium text-ink">{diff.key}</span>
              <span class="font-mono text-[11px] text-amber-300 tabular-nums">
                {diff.oldSummary} -&gt; {diff.newSummary}
              </span>
            </li>
          {/each}
        </ul>
      </div>

      {#if nonSensitiveDirtyCount > 0}
        <p class="font-mono text-[11px] text-ink-dim">
          +{nonSensitiveDirtyCount} additional non-sensitive {nonSensitiveDirtyCount === 1
            ? 'setting'
            : 'settings'} will be applied in the same batch.
        </p>
      {/if}
    </div>

    <div class="flex items-center justify-end gap-2 border-t border-line bg-surface-elevated px-5 py-3">
      <button
        type="button"
        disabled={consoleStore.settingsSaving}
        onclick={closeSensitiveModal}
        class="cursor-pointer rounded-lg border border-line-strong bg-canvas px-3.5 py-1.5 text-xs font-medium text-ink-muted transition-colors hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
      >
        Cancel
      </button>
      <button
        type="button"
        disabled={consoleStore.settingsSaving}
        onclick={() => void commitSave(true)}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-amber-300 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Check class="h-3.5 w-3.5" />
        {consoleStore.settingsSaving ? 'Applying...' : 'Confirm & Apply'}
      </button>
    </div>
  </dialog>
{/if}

{#if restartModalOpen}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      closeRestartModal();
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget) closeRestartModal();
    }}
    aria-labelledby="restart-confirm-title"
    class="m-auto w-full max-w-lg rounded-xl border border-line-strong bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-5 py-3.5">
      <div class="min-w-0">
        <h2 id="restart-confirm-title" class="truncate text-sm font-semibold text-ink">
          Restart Muara Gateway
        </h2>
        <p class="mt-0.5 truncate text-xs text-ink-dim">
          In-process host reload — applies saved transport session limits
        </p>
      </div>
      <button
        type="button"
        disabled={consoleStore.systemRestarting}
        onclick={closeRestartModal}
        aria-label="Close restart confirmation modal"
        class="cursor-pointer rounded-md p-1.5 text-ink-muted transition-colors hover:bg-surface-elevated hover:text-ink disabled:opacity-50"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <div class="space-y-3.5 p-5">
      <div
        class="flex items-start gap-2.5 rounded-lg border border-amber-700 bg-amber-950/35 p-3 text-xs text-amber-200"
      >
        <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <p class="leading-relaxed">
          Active MCP client sessions and live event streams will briefly disconnect while the HTTP host reloads in-process, then reconnect automatically. This action is recorded in Live Audit.
        </p>
      </div>

      {#if dirtyItems.length > 0}
        <p class="font-mono text-[11px] text-amber-300">
          Note: {dirtyItems.length} unsaved draft {dirtyItems.length === 1 ? 'change' : 'changes'} will remain unsaved unless you click Save Changes first.
        </p>
      {/if}
    </div>

    <div class="flex items-center justify-end gap-2 border-t border-line bg-surface-elevated px-5 py-3">
      <button
        type="button"
        disabled={consoleStore.systemRestarting}
        onclick={closeRestartModal}
        class="cursor-pointer rounded-lg border border-line-strong bg-canvas px-3.5 py-1.5 text-xs font-medium text-ink-muted transition-colors hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
      >
        Cancel
      </button>
      <button
        type="button"
        disabled={consoleStore.systemRestarting}
        onclick={confirmRestartGateway}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-amber-300 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <RotateCcw class="h-3.5 w-3.5" />
        Restart Now
      </button>
    </div>
  </dialog>
{/if}
