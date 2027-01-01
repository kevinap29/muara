<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import Layers from '@lucide/svelte/icons/layers';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
  import { api } from '../api';
  import { PROFILE_UPSTREAM_CHIP_CAP } from '../constants';
  import { modalLifecycle } from '../helpers/dialog';
  import {
    copyToClipboard,
    extractErrorMessage,
    extractFieldErrors,
    isReservedSlug,
    isValidSlug,
    pluralize
  } from '../helpers/format';
  import { buildEndpointUrl } from '../helpers/snippets';
  import { consoleStore } from '../state/console.svelte';
  import type { ProfileDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let modalOpen = $state(false);
  let editingProfile = $state.raw<ProfileDto | null>(null);
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let fieldErrors = $state.raw<Record<string, string>>({});

  let formSlug = $state('');
  let formDisplayName = $state('');
  let formDescription = $state('');
  let formUpstreamSlugs = $state<string[]>([]);

  let deleteTarget = $state.raw<ProfileDto | null>(null);
  let deleting = $state(false);
  let expandedProfileSlugs = $state<Record<string, boolean>>({});

  let copiedPathId = $state<string | null>(null);
  let copiedTimer: number | null = null;

  $effect(() => {
    return () => {
      if (copiedTimer !== null) {
        window.clearTimeout(copiedTimer);
        copiedTimer = null;
      }
    };
  });

  function openCreateModal(): void {
    editingProfile = null;
    formSlug = '';
    formDisplayName = '';
    formDescription = '';
    formUpstreamSlugs = [];
    formError = null;
    fieldErrors = {};
    modalOpen = true;
  }

  function openEditModal(profile: ProfileDto): void {
    editingProfile = profile;
    formSlug = profile.slug;
    formDisplayName = profile.displayName;
    formDescription = profile.description ?? '';
    formUpstreamSlugs = [...profile.upstreamSlugs];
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

  function toggleUpstreamSelection(slug: string): void {
    if (formUpstreamSlugs.includes(slug)) {
      formUpstreamSlugs = formUpstreamSlugs.filter((s) => s !== slug);
    } else {
      formUpstreamSlugs = [...formUpstreamSlugs, slug];
    }
  }

  function toggleExpanded(slug: string): void {
    expandedProfileSlugs = {
      ...expandedProfileSlugs,
      [slug]: !expandedProfileSlugs[slug]
    };
  }

  const profileEntries = $derived(
    consoleStore.profiles.map((profile) => {
      const isExpanded = Boolean(expandedProfileSlugs[profile.slug]);
      const hiddenCount = Math.max(0, profile.upstreamSlugs.length - PROFILE_UPSTREAM_CHIP_CAP);
      const visibleSlugs = isExpanded
        ? profile.upstreamSlugs
        : profile.upstreamSlugs.slice(0, PROFILE_UPSTREAM_CHIP_CAP);
      return {
        profile,
        fullUrl: getFullEndpointUrl(profile),
        isExpanded,
        hiddenCount,
        visibleSlugs
      };
    })
  );

  function getFullEndpointUrl(profile: ProfileDto): string {
    return buildEndpointUrl(
      consoleStore.overview?.publicBaseUrl,
      consoleStore.overview?.publicPort ?? 8200,
      profile.endpointPath
    );
  }

  async function copyEndpoint(profile: ProfileDto): Promise<void> {
    const ok = await copyToClipboard(getFullEndpointUrl(profile));
    if (!ok) return;
    copiedPathId = profile.id;
    if (copiedTimer !== null) window.clearTimeout(copiedTimer);
    copiedTimer = window.setTimeout(() => {
      copiedPathId = null;
      copiedTimer = null;
    }, 1800);
  }

  async function handleSubmit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (saving) return;

    const errors: Record<string, string> = {};
    let firstMessage: string | null = null;
    const setErr = (field: string, msg: string) => {
      errors[field] = msg;
      if (!firstMessage) firstMessage = msg;
    };

    const slug = formSlug.trim();
    if (!editingProfile) {
      if (isReservedSlug(slug)) {
        setErr('slug', `Slug "${slug}" is reserved. Choose a different profile slug.`);
      } else if (!isValidSlug(slug)) {
        setErr(
          'slug',
          'Slug must be 1–64 lowercase alphanumeric characters, "-" or "_", starting with a letter or digit.'
        );
      }
    }
    if (!formDisplayName.trim()) {
      setErr('displayname', 'Display name is required.');
    }

    fieldErrors = errors;
    formError = firstMessage;
    if (firstMessage) return;

    saving = true;
    const payload = {
      slug,
      displayName: formDisplayName.trim(),
      description: formDescription.trim() || null,
      upstreamSlugs: formUpstreamSlugs
    };

    try {
      const saved = editingProfile
        ? await api.updateProfile(editingProfile.slug, payload)
        : await api.createProfile(payload);
      modalOpen = false;
      fieldErrors = {};
      formError = null;
      await consoleStore.refreshProfilesAndOverview();
      consoleStore.pushToast(
        'success',
        editingProfile ? `Updated profile "${saved.slug}".` : `Created profile "${saved.slug}".`
      );
    } catch (err) {
      fieldErrors = extractFieldErrors(err);
      formError = extractErrorMessage(err);
    } finally {
      saving = false;
    }
  }

  async function confirmDelete(): Promise<void> {
    if (!deleteTarget || deleteTarget.isDefault || deleting) return;
    deleting = true;
    const slug = deleteTarget.slug;
    try {
      await api.deleteProfile(slug);
      deleteTarget = null;
      await consoleStore.refreshProfilesAndOverview();
      consoleStore.pushToast('success', `Deleted profile "${slug}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      deleting = false;
    }
  }
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-sm text-ink-muted">
      Group upstreams into isolated virtual endpoints. Reserved slugs <code class="text-ink">sse</code> and
      <code class="text-ink">message</code> are blocked.
    </p>
    <button
      type="button"
      onclick={openCreateModal}
      class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-accent-bright"
    >
      <Plus class="h-4 w-4" />
      New Profile
    </button>
  </div>

  {#if consoleStore.loadingData && consoleStore.profiles.length === 0}
    <div class="rounded-xl border border-line bg-surface px-6 py-12 text-center text-sm text-ink-dim">
      Loading profiles...
    </div>
  {:else if consoleStore.profiles.length === 0}
    <div class="rounded-xl border border-line bg-surface px-6 py-12 text-center text-sm text-ink-dim">
      No virtual profiles found.
    </div>
  {:else}
    <div
      class={[
        'grid gap-4',
        consoleStore.profiles.length === 1 ? 'max-w-2xl grid-cols-1' : 'grid-cols-1 lg:grid-cols-2'
      ]}
    >
      {#each profileEntries as { profile, fullUrl, isExpanded, hiddenCount, visibleSlugs } (profile.id)}
        <article class="flex flex-col justify-between gap-4 rounded-xl border border-line bg-surface p-5">
          <div class="space-y-3">
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0 space-y-1">
                <div class="flex flex-wrap items-center gap-2">
                  <Layers class="h-4 w-4 shrink-0 text-accent-bright" />
                  <h2 class="truncate text-sm font-semibold text-ink">{profile.displayName}</h2>
                  {#if profile.isDefault}
                    <span
                      class="rounded-full border border-accent/30 bg-accent/15 px-2 py-0.5 font-mono text-[10px] font-medium text-accent-bright"
                    >
                      default
                    </span>
                  {:else}
                    <span
                      class="rounded-full border border-line bg-surface-elevated px-2 py-0.5 font-mono text-[10px] font-medium text-ink-muted"
                    >
                      /{profile.slug}
                    </span>
                  {/if}
                </div>
                {#if profile.description}
                  <p class="line-clamp-2 text-xs leading-relaxed text-ink-muted" title={profile.description}>
                    {profile.description}
                  </p>
                {/if}
              </div>
              <span
                class="shrink-0 rounded-md border border-line bg-surface-elevated px-2.5 py-1 font-mono text-xs text-ink tabular-nums"
              >
                {pluralize(profile.activeToolCount, 'tool')}
              </span>
            </div>

            <div class="flex items-center justify-between gap-2 rounded-lg border border-line bg-canvas px-3 py-2">
              <code
                class="min-w-0 flex-1 truncate font-mono text-xs text-accent-bright"
                title={fullUrl}
              >
                {fullUrl}
              </code>
              <button
                type="button"
                onclick={() => copyEndpoint(profile)}
                aria-label={`Copy endpoint URL for ${profile.slug}`}
                class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-line px-2 py-1 text-[11px] font-medium text-ink-muted transition-colors hover:bg-surface-elevated hover:text-ink"
              >
                {#if copiedPathId === profile.id}
                  <Check class="h-3 w-3 text-emerald-400" />
                  Copied
                {:else}
                  <Copy class="h-3 w-3" />
                  Copy
                {/if}
              </button>
            </div>

            <div class="space-y-2">
              <div class="flex items-center justify-between text-[11px] text-ink-dim">
                <span>Attached upstreams ({profile.upstreamSlugs.length})</span>
                {#if isExpanded && hiddenCount > 0}
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onclick={() => toggleExpanded(profile.slug)}
                    class="cursor-pointer font-medium text-accent-bright hover:underline"
                  >
                    Show less
                  </button>
                {/if}
              </div>

              {#if profile.upstreamSlugs.length === 0}
                <p class="text-xs text-ink-dim">None attached yet.</p>
              {:else}
                <div class="flex flex-wrap items-center gap-1.5">
                  {#each visibleSlugs as upSlug (upSlug)}
                    <span class="rounded-md border border-line bg-surface-elevated px-2 py-0.5 font-mono text-[11px] text-ink-muted">
                      {upSlug}
                    </span>
                  {/each}
                  {#if !isExpanded && hiddenCount > 0}
                    <button
                      type="button"
                      aria-expanded={isExpanded}
                      onclick={() => toggleExpanded(profile.slug)}
                      class="cursor-pointer rounded-md border border-accent/25 bg-accent/10 px-2 py-0.5 font-mono text-[11px] text-accent-bright transition-colors hover:bg-accent/20"
                    >
                      +{hiddenCount} more
                    </button>
                  {/if}
                </div>
              {/if}
            </div>
          </div>

          <div class="flex items-center justify-end gap-2 border-t border-line pt-3">
            <button
              type="button"
              onclick={() => openEditModal(profile)}
              class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong"
            >
              <Pencil class="h-3.5 w-3.5" />
              Edit
            </button>
            <button
              type="button"
              disabled={profile.isDefault}
              title={profile.isDefault ? 'The default profile cannot be deleted.' : 'Delete profile'}
              onclick={() => {
                if (!profile.isDefault) deleteTarget = profile;
              }}
              class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink-muted transition-colors hover:border-rose-500/50 hover:text-rose-400 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-line disabled:hover:text-ink-muted"
            >
              <Trash2 class="h-3.5 w-3.5" />
              Delete
            </button>
          </div>
        </article>
      {/each}
    </div>
  {/if}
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
    aria-labelledby="profile-modal-title"
    class="m-auto w-full max-w-lg rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <h2 id="profile-modal-title" class="text-base font-semibold text-ink">
        {editingProfile ? `Edit profile: ${editingProfile.slug}` : 'New Profile'}
      </h2>
      <button
        type="button"
        onclick={closeModal}
        aria-label="Close modal"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <form novalidate onsubmit={handleSubmit} class="space-y-4 px-6 py-5">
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
          <label for="prof-slug" class="block text-xs font-medium text-ink-muted">Slug</label>
          <input
            id="prof-slug"
            type="text"
            bind:value={formSlug}
            disabled={editingProfile !== null}
            placeholder="engineering"
            aria-invalid={Boolean(fieldErrors.slug)}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink placeholder:text-ink-dim focus:border-accent disabled:opacity-60"
          />
          {#if fieldErrors.slug}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.slug}</p>
          {:else}
            <p class="mt-1 text-[11px] text-ink-dim">Avoid reserved: sse, message</p>
          {/if}
        </div>

        <div>
          <label for="prof-name" class="block text-xs font-medium text-ink-muted">Display name</label>
          <input
            id="prof-name"
            type="text"
            bind:value={formDisplayName}
            placeholder="Engineering Team"
            aria-invalid={Boolean(fieldErrors.displayname)}
            class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
          />
          {#if fieldErrors.displayname}
            <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.displayname}</p>
          {/if}
        </div>
      </div>

      <div>
        <label for="prof-desc" class="block text-xs font-medium text-ink-muted">Description</label>
        <textarea
          id="prof-desc"
          rows="2"
          bind:value={formDescription}
          placeholder="Optional notes about clients or scope..."
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
        ></textarea>
      </div>

      <div>
        <span class="block text-xs font-medium text-ink-muted">Attached upstreams</span>
        {#if consoleStore.upstreams.length === 0}
          <p class="mt-2 rounded-lg border border-line bg-canvas px-3 py-2.5 text-xs text-ink-dim">
            No upstreams configured yet. You can attach upstreams after creating them.
          </p>
        {:else}
          <div class="muara-scroll mt-2 max-h-48 space-y-1.5 overflow-y-auto rounded-lg border border-line bg-canvas p-2.5">
            {#each consoleStore.upstreams as up (up.id)}
              <label class="flex cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-1.5 hover:bg-surface-elevated">
                <span class="flex min-w-0 items-center gap-2.5">
                  <input
                    type="checkbox"
                    checked={formUpstreamSlugs.includes(up.slug)}
                    onchange={() => toggleUpstreamSelection(up.slug)}
                    class="h-4 w-4 rounded border-line bg-surface accent-sky-500"
                  />
                  <span class="truncate text-xs font-medium text-ink">{up.displayName}</span>
                  <span class="font-mono text-[11px] text-ink-dim">{up.slug}</span>
                </span>
                <span class="shrink-0 font-mono text-[11px] text-ink-dim tabular-nums">
                  {pluralize(up.discoveredToolCount, 'tool')}
                </span>
              </label>
            {/each}
          </div>
        {/if}
      </div>

      <div class="flex items-center justify-end gap-2.5 border-t border-line pt-4">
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
          class="cursor-pointer rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-accent-bright disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save Profile'}
        </button>
      </div>
    </form>
  </dialog>
{/if}

<ConfirmDialog
  open={deleteTarget !== null}
  title={deleteTarget ? `Delete profile "${deleteTarget.slug}"?` : 'Delete profile?'}
  description="Active OAuth tokens and unconsumed auth codes scoped to this profile will be revoked immediately."
  confirmLabel="Delete profile"
  busy={deleting}
  onConfirm={confirmDelete}
  onCancel={() => {
    deleteTarget = null;
  }}
/>
