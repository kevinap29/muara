<script lang="ts">
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
  import { api } from '../api';
  import { modalLifecycle } from '../helpers/dialog';
  import {
    extractErrorMessage,
    extractFieldErrors,
    formatDateTime,
    formatRelativeTime,
    isPatExpired
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { PatDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  interface Props {
    profileOptions: ReadonlyArray<SelectOption>;
  }

  let { profileOptions }: Props = $props();

  let searchQuery = $state('');
  let activeOnly = $state(false);

  let modalOpen = $state(false);
  let patName = $state('');
  let patProfileSlug = $state('');
  let patExpiresLocal = $state('');
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let fieldErrors = $state.raw<Record<string, string>>({});

  let revokeTarget = $state.raw<PatDto | null>(null);
  let deleteTarget = $state.raw<PatDto | null>(null);
  let actionBusy = $state(false);

  const filteredPats = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return consoleStore.pats
      .map((pat) => {
        const expired = isPatExpired(pat.expiresUtc);
        const isInactive = Boolean(pat.revokedUtc) || expired;
        return { pat, expired, isInactive };
      })
      .filter(({ pat, isInactive }) => {
        if (activeOnly && isInactive) return false;
        if (!q) return true;
        return (
          pat.name.toLowerCase().includes(q) ||
          pat.tokenPrefix.toLowerCase().includes(q) ||
          (pat.profileSlug ?? '').toLowerCase().includes(q)
        );
      });
  });

  function relativeTime(iso: string | null | undefined): string {
    void consoleStore.relativeTimeTick;
    return formatRelativeTime(iso);
  }

  function openCreateModal(): void {
    patName = '';
    patProfileSlug = '';
    patExpiresLocal = '';
    formError = null;
    fieldErrors = {};
    modalOpen = true;
  }

  function closeModal(): void {
    if (saving) return;
    modalOpen = false;
    formError = null;
    fieldErrors = {};
  }

  async function submitPat(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (saving) return;

    const errors: Record<string, string> = {};
    let firstMessage: string | null = null;
    const setErr = (field: string, msg: string) => {
      errors[field] = msg;
      if (!firstMessage) firstMessage = msg;
    };

    const name = patName.trim();
    if (!name) {
      setErr('name', 'Token name is required.');
    }

    let expiresUtc: string | null = null;
    if (patExpiresLocal) {
      const parsed = new Date(patExpiresLocal);
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        setErr('expiresutc', 'Expiration timestamp must be in the future.');
      } else {
        expiresUtc = parsed.toISOString();
      }
    }

    fieldErrors = errors;
    formError = firstMessage;
    if (firstMessage) return;

    saving = true;
    try {
      const result = await api.createPat({
        name,
        profileSlug: patProfileSlug.trim() || null,
        expiresUtc
      });
      modalOpen = false;
      fieldErrors = {};
      formError = null;
      await consoleStore.refreshPats();
      consoleStore.showSecret({
        title: 'Personal Access Token Created',
        subtitle: result.pat.profileSlug
          ? `Pinned to profile "${result.pat.profileSlug}"`
          : 'Flexible scope across all profiles',
        secretLabel: 'Plaintext token',
        secretValue: result.plaintextToken
      });
    } catch (err) {
      fieldErrors = extractFieldErrors(err);
      formError = extractErrorMessage(err);
    } finally {
      saving = false;
    }
  }

  async function confirmRevokePat(): Promise<void> {
    if (!revokeTarget || actionBusy) return;
    actionBusy = true;
    const target = revokeTarget;
    try {
      await api.revokePat(target.id);
      revokeTarget = null;
      await consoleStore.refreshPats();
      consoleStore.pushToast('success', `Revoked PAT "${target.name}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      actionBusy = false;
    }
  }

  async function confirmDeletePat(): Promise<void> {
    if (!deleteTarget || actionBusy) return;
    actionBusy = true;
    const target = deleteTarget;
    try {
      await api.deletePat(target.id);
      deleteTarget = null;
      await consoleStore.refreshPats();
      consoleStore.pushToast('success', `Deleted PAT "${target.name}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      actionBusy = false;
    }
  }
</script>

<section class="overflow-hidden rounded-xl border border-line bg-surface">
  <div class="flex flex-col gap-3 border-b border-line px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
    <div class="flex items-center gap-2.5">
      <KeyRound class="h-4 w-4 shrink-0 text-accent-bright" />
      <div>
        <h2 class="text-sm font-semibold text-ink">Personal Access Tokens (PATs)</h2>
        <p class="text-xs text-ink-dim">
          Issue flexible tokens or pin them to a single virtual profile.
        </p>
      </div>
    </div>

    <div class="flex flex-wrap items-center gap-2">
      <div class="relative">
        <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-dim" />
        <input
          type="search"
          bind:value={searchQuery}
          placeholder="Search PATs..."
          aria-label="Search Personal Access Tokens"
          class="w-44 rounded-md border border-line bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-dim focus:border-accent sm:w-48"
        />
      </div>

      <button
        type="button"
        aria-pressed={activeOnly}
        onclick={() => {
          activeOnly = !activeOnly;
        }}
        class={[
          'cursor-pointer rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors',
          activeOnly
            ? 'border-accent/40 bg-accent/15 text-accent-bright'
            : 'border-line bg-surface-elevated text-ink-muted hover:text-ink'
        ]}
      >
        Active only
      </button>

      <button
        type="button"
        onclick={openCreateModal}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-accent-bright"
      >
        <Plus class="h-3.5 w-3.5" />
        Create PAT
      </button>
    </div>
  </div>

  {#if consoleStore.pats.length === 0}
    <div class="px-5 py-10 text-center text-sm text-ink-dim">No personal access tokens issued yet.</div>
  {:else if filteredPats.length === 0}
    <div class="px-5 py-8 text-center text-xs text-ink-dim">No PATs match the current filter.</div>
  {:else}
    <div class="muara-scroll overflow-x-auto">
      <table class="w-full min-w-[720px] border-collapse text-left text-xs">
        <thead class="border-b border-line bg-surface-elevated text-[11px] uppercase tracking-wider text-ink-dim">
          <tr>
            <th class="px-4 py-2.5 font-medium">Name</th>
            <th class="px-4 py-2.5 font-medium">Prefix</th>
            <th class="px-4 py-2.5 font-medium">Scope</th>
            <th class="px-4 py-2.5 font-medium">Status</th>
            <th class="px-4 py-2.5 font-medium">Last used</th>
            <th class="px-4 py-2.5 font-medium">Expires</th>
            <th class="px-4 py-2.5 text-right font-medium">Actions</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-line">
          {#each filteredPats as { pat, expired, isInactive } (pat.id)}
            <tr class="transition-colors hover:bg-surface-elevated/60">
              <td class="px-4 py-3 font-medium text-ink">{pat.name}</td>
              <td class="px-4 py-3 font-mono text-ink-muted">{pat.tokenPrefix}…</td>
              <td class="px-4 py-3">
                {#if pat.profileSlug}
                  <span class="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-accent-bright">
                    {pat.profileSlug}
                  </span>
                {:else}
                  <span class="text-ink-muted">Flexible (all)</span>
                {/if}
              </td>
              <td class="px-4 py-3">
                {#if pat.revokedUtc}
                  <span class="inline-flex items-center gap-1.5 rounded-full border border-rose-500/25 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                    <span class="h-1.5 w-1.5 rounded-full bg-rose-400"></span>
                    Revoked
                  </span>
                {:else if expired}
                  <span class="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                    <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>
                    Expired
                  </span>
                {:else}
                  <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                    <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
                    Active
                  </span>
                {/if}
              </td>
              <td class="px-4 py-3 text-ink-dim" title={formatDateTime(pat.lastUsedUtc)}>
                {relativeTime(pat.lastUsedUtc)}
              </td>
              <td class="px-4 py-3 font-mono text-ink-dim">{formatDateTime(pat.expiresUtc)}</td>
              <td class="px-4 py-3 text-right">
                {#if isInactive}
                  <button
                    type="button"
                    onclick={() => {
                      deleteTarget = pat;
                    }}
                    aria-label={`Delete PAT ${pat.name}`}
                    title="Delete revoked or expired PAT"
                    class="inline-flex cursor-pointer items-center justify-center rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-400"
                  >
                    <Trash2 class="h-3.5 w-3.5" />
                  </button>
                {:else}
                  <button
                    type="button"
                    onclick={() => {
                      revokeTarget = pat;
                    }}
                    class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20"
                  >
                    Revoke
                  </button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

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
    aria-labelledby="pat-modal-title"
    class="m-auto w-full max-w-md rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <h2 id="pat-modal-title" class="text-base font-semibold text-ink">Create Personal Access Token</h2>
      <button
        type="button"
        onclick={closeModal}
        aria-label="Close modal"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <form novalidate onsubmit={submitPat} class="space-y-4 px-6 py-5">
      {#if formError}
        <div
          role="alert"
          class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
        >
          {formError}
        </div>
      {/if}

      <div>
        <label for="pat-name" class="block text-xs font-medium text-ink-muted">Token name</label>
        <input
          id="pat-name"
          type="text"
          bind:value={patName}
          placeholder="Desktop Agent"
          aria-invalid={Boolean(fieldErrors.name)}
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
        />
        {#if fieldErrors.name}
          <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.name}</p>
        {/if}
      </div>

      <div>
        <label for="pat-profile" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Profile scope
        </label>
        <SearchableSelect
          id="pat-profile"
          options={profileOptions}
          bind:value={patProfileSlug}
          allowEmpty={true}
          emptyLabel="Flexible (all profiles)"
          ariaLabel="PAT profile scope"
        />
      </div>

      <div>
        <label for="pat-expiry" class="block text-xs font-medium text-ink-muted">
          Expiration (optional)
        </label>
        <input
          id="pat-expiry"
          type="datetime-local"
          bind:value={patExpiresLocal}
          aria-invalid={Boolean(fieldErrors.expiresutc)}
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent"
        />
        {#if fieldErrors.expiresutc}
          <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.expiresutc}</p>
        {/if}
      </div>

      <div class="flex items-center justify-end gap-2.5 border-t border-line pt-4">
        <button
          type="button"
          disabled={saving}
          onclick={closeModal}
          class="cursor-pointer rounded-lg border border-line px-4 py-2 text-sm font-medium text-ink-muted hover:text-ink disabled:opacity-50"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={saving}
          class="cursor-pointer rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-accent-bright disabled:opacity-50"
        >
          {saving ? 'Creating...' : 'Create PAT'}
        </button>
      </div>
    </form>
  </dialog>
{/if}

<ConfirmDialog
  open={revokeTarget !== null}
  title={revokeTarget ? `Revoke PAT "${revokeTarget.name}"?` : 'Revoke PAT?'}
  description="Clients presenting this token will immediately receive 401 Unauthorized."
  confirmLabel="Revoke PAT"
  busy={actionBusy}
  onConfirm={confirmRevokePat}
  onCancel={() => {
    revokeTarget = null;
  }}
/>

<ConfirmDialog
  open={deleteTarget !== null}
  title={deleteTarget ? `Delete PAT "${deleteTarget.name}"?` : 'Delete PAT?'}
  description="This permanently removes the revoked or expired token record from the gateway database."
  confirmLabel="Delete PAT"
  busy={actionBusy}
  onConfirm={confirmDeletePat}
  onCancel={() => {
    deleteTarget = null;
  }}
/>
