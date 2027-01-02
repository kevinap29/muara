<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Search from '@lucide/svelte/icons/search';
  import Shield from '@lucide/svelte/icons/shield';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
  import { api } from '../api';
  import { OAUTH_GRANT_AUTHORIZATION_CODE, OAUTH_GRANT_REFRESH_TOKEN } from '../constants';
  import { modalLifecycle } from '../helpers/dialog';
  import {
    copyToClipboard,
    extractErrorMessage,
    extractFieldErrors,
    formatDateTime,
    isPatExpired
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { OAuthClientDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  interface Props {
    profileOptions: ReadonlyArray<SelectOption>;
  }

  let { profileOptions }: Props = $props();

  let searchQuery = $state('');
  let activeOnly = $state(false);

  let modalOpen = $state(false);
  let editingClient = $state.raw<OAuthClientDto | null>(null);
  let clientName = $state('');
  let redirectUrisRaw = $state('');
  let allowedProfileSlug = $state('');
  let confidential = $state(false);
  let allowRefreshToken = $state(true);
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let fieldErrors = $state.raw<Record<string, string>>({});

  let rotatingClientId = $state<string | null>(null);
  let revokeTarget = $state.raw<OAuthClientDto | null>(null);
  let deleteTarget = $state.raw<OAuthClientDto | null>(null);
  let actionBusy = $state(false);

  let endpointCopied = $state(false);
  let endpointTimer: number | null = null;

  $effect(() => {
    return () => {
      if (endpointTimer !== null) {
        window.clearTimeout(endpointTimer);
        endpointTimer = null;
      }
    };
  });

  $effect(() => {
    const pendingId = consoleStore.pendingEditOAuthClientId;
    if (!pendingId) return;
    const target = consoleStore.oauthClients.find((c) => c.clientId === pendingId);
    if (target) {
      consoleStore.consumePendingEditOAuthClientId();
      if (!target.revokedUtc && !target.isDynamic) {
        openEditModal(target);
      }
    } else if (!consoleStore.loadingData) {
      consoleStore.consumePendingEditOAuthClientId();
    }
  });

  const filteredClients = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return consoleStore.oauthClients
      .map((client) => {
        const expired = isPatExpired(client.expiresUtc ?? null);
        const isInactive = Boolean(client.revokedUtc) || expired;
        const isUnconfigured = !isInactive && client.redirectUris.length === 0;
        return { client, expired, isInactive, isUnconfigured };
      })
      .filter(({ client, isInactive, isUnconfigured }) => {
        if (activeOnly && (isInactive || isUnconfigured)) return false;
        if (!q) return true;
        return (
          client.clientName.toLowerCase().includes(q) ||
          client.clientId.toLowerCase().includes(q) ||
          client.redirectUris.some((uri) => uri.toLowerCase().includes(q)) ||
          (client.grantTypes ?? []).some((grant) => grant.toLowerCase().includes(q))
        );
      });
  });

  function getClientGrants(client: OAuthClientDto): string[] {
    return client.grantTypes && client.grantTypes.length > 0
      ? client.grantTypes
      : [OAUTH_GRANT_AUTHORIZATION_CODE];
  }

  function openCreateModal(): void {
    editingClient = null;
    clientName = '';
    redirectUrisRaw = '';
    allowedProfileSlug = '';
    confidential = false;
    allowRefreshToken = true;
    formError = null;
    fieldErrors = {};
    modalOpen = true;
  }

  function openEditModal(client: OAuthClientDto): void {
    editingClient = client;
    clientName = client.clientName;
    redirectUrisRaw = client.redirectUris.join('\n');
    allowedProfileSlug = client.allowedProfileSlug ?? '';
    confidential = client.hasClientSecret;
    allowRefreshToken = getClientGrants(client).includes(OAUTH_GRANT_REFRESH_TOKEN);
    formError = null;
    fieldErrors = {};
    modalOpen = true;
  }

  function closeModal(): void {
    if (saving) return;
    modalOpen = false;
    editingClient = null;
    formError = null;
    fieldErrors = {};
  }

  async function submitClient(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (saving) return;

    const errors: Record<string, string> = {};
    let firstMessage: string | null = null;
    const setErr = (field: string, msg: string) => {
      errors[field] = msg;
      if (!firstMessage) firstMessage = msg;
    };

    const trimmedName = clientName.trim();
    if (!trimmedName) {
      setErr('clientname', 'Client name is required.');
    }

    const redirectUris = redirectUrisRaw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (redirectUris.length === 0 || redirectUris.length > 20) {
      setErr('redirecturis', 'Provide between 1 and 20 exact redirect URIs (one per line).');
    }

    fieldErrors = errors;
    formError = firstMessage;
    if (firstMessage) return;

    saving = true;
    const targetEdit = editingClient;
    const grantTypes = allowRefreshToken
      ? [OAUTH_GRANT_AUTHORIZATION_CODE, OAUTH_GRANT_REFRESH_TOKEN]
      : [OAUTH_GRANT_AUTHORIZATION_CODE];
    try {
      if (targetEdit) {
        const updated = await api.updateOAuthClient(targetEdit.clientId, {
          clientName: trimmedName,
          redirectUris,
          allowedProfileSlug: allowedProfileSlug.trim() || null,
          grantTypes
        });
        modalOpen = false;
        editingClient = null;
        fieldErrors = {};
        formError = null;
        await consoleStore.refreshOAuthClients();
        consoleStore.pushToast('success', `Updated OAuth client "${updated.clientName}".`);
      } else {
        const result = await api.createOAuthClient({
          clientName: trimmedName,
          redirectUris,
          allowedProfileSlug: allowedProfileSlug.trim() || null,
          confidential,
          grantTypes
        });
        modalOpen = false;
        fieldErrors = {};
        formError = null;
        await consoleStore.refreshOAuthClients();

        if (result.clientSecret) {
          consoleStore.showSecret({
            title: 'Confidential OAuth Client Created',
            subtitle: result.client.clientName,
            secondaryLabel: 'Client ID',
            secondaryValue: result.client.clientId,
            secretLabel: 'Client secret',
            secretValue: result.clientSecret
          });
        } else {
          consoleStore.pushToast(
            'success',
            `Created public PKCE client "${result.client.clientName}" (${result.client.clientId}).`
          );
        }
      }
    } catch (err) {
      fieldErrors = extractFieldErrors(err);
      formError = extractErrorMessage(err);
    } finally {
      saving = false;
    }
  }

  async function rotateSecret(client: OAuthClientDto): Promise<void> {
    if (rotatingClientId || !client.hasClientSecret || client.revokedUtc) return;
    rotatingClientId = client.clientId;
    try {
      const result = await api.rotateOAuthClientSecret(client.clientId);
      consoleStore.showSecret({
        title: 'OAuth Client Secret Rotated',
        subtitle: client.clientName,
        secondaryLabel: 'Client ID',
        secondaryValue: result.clientId,
        secretLabel: 'New client secret',
        secretValue: result.clientSecret
      });
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      rotatingClientId = null;
    }
  }

  async function confirmRevokeClient(): Promise<void> {
    if (!revokeTarget || actionBusy) return;
    actionBusy = true;
    const target = revokeTarget;
    try {
      await api.revokeOAuthClient(target.clientId);
      revokeTarget = null;
      await consoleStore.refreshOAuthClients();
      consoleStore.pushToast('success', `Revoked OAuth client "${target.clientName}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      actionBusy = false;
    }
  }

  async function confirmDeleteClient(): Promise<void> {
    if (!deleteTarget || actionBusy) return;
    actionBusy = true;
    const target = deleteTarget;
    try {
      await api.deleteOAuthClient(target.clientId);
      deleteTarget = null;
      await consoleStore.refreshOAuthClients();
      consoleStore.pushToast('success', `Deleted OAuth client "${target.clientName}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      actionBusy = false;
    }
  }

  async function copyRegistrationEndpoint(): Promise<void> {
    const endpoint = consoleStore.capabilities?.registrationEndpoint;
    if (!endpoint) return;
    const ok = await copyToClipboard(endpoint);
    if (!ok) return;
    endpointCopied = true;
    if (endpointTimer !== null) window.clearTimeout(endpointTimer);
    endpointTimer = window.setTimeout(() => {
      endpointCopied = false;
      endpointTimer = null;
    }, 2000);
  }

  function formatOAuthClientMeta(client: OAuthClientDto): string {
    const origin = client.isDynamic ? 'dcr' : 'static';
    const kind = client.hasClientSecret ? 'confidential' : 'pkce';
    const authMethod =
      !client.isDynamic && client.hasClientSecret && client.tokenEndpointAuthMethod === 'none'
        ? 'legacy'
        : client.tokenEndpointAuthMethod || 'none';
    const parts = [origin, kind, authMethod];
    if (client.allowedProfileSlug) {
      parts.push(`profile:${client.allowedProfileSlug}`);
    }
    if (client.expiresUtc) {
      parts.push(`exp ${client.expiresUtc.slice(0, 10)}`);
    }
    return parts.join(' · ');
  }
</script>

<section class="overflow-hidden rounded-xl border border-line bg-surface">
  <div class="flex flex-col gap-3 border-b border-line px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
    <div class="flex items-center gap-2.5">
      <Shield class="h-4 w-4 shrink-0 text-accent-bright" />
      <div>
        <h2 class="text-sm font-semibold text-ink">OAuth Clients</h2>
        <p class="text-xs text-ink-dim">
          Static and RFC 7591 dynamic OAuth 2.1 clients with PKCE S256 and exact redirect URI allowlists.
        </p>
      </div>
    </div>

    <div class="flex flex-wrap items-center gap-2">
      <div class="relative">
        <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-dim" />
        <input
          type="search"
          bind:value={searchQuery}
          placeholder="Search OAuth clients..."
          aria-label="Search OAuth clients"
          class="w-44 rounded-md border border-line bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-dim focus:border-accent sm:w-52"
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
        Register Client
      </button>
    </div>
  </div>

  <!-- DCR Status Summary -->
  <div class="border-b border-line bg-canvas/60 px-5 py-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex flex-wrap items-center gap-2.5">
        <span class="text-xs font-medium text-ink">Dynamic Client Registration (RFC 7591)</span>
        {#if consoleStore.capabilities?.enableDynamicClientRegistration}
          <span class="inline-flex items-center gap-1.5 font-mono text-[11px] text-emerald-300">
            <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
            Enabled
          </span>
        {:else if consoleStore.capabilities}
          <span class="inline-flex items-center gap-1.5 font-mono text-[11px] text-ink-muted">
            <span class="h-1.5 w-1.5 rounded-full bg-zinc-500"></span>
            Disabled
          </span>
        {:else}
          <span class="inline-flex items-center gap-1.5 font-mono text-[11px] text-ink-dim">
            <span class="h-1.5 w-1.5 rounded-full bg-zinc-600"></span>
            Unavailable
          </span>
        {/if}
      </div>

      <div class="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-muted tabular-nums">
        {#if consoleStore.capabilities}
          <span>Max Clients: <strong class="text-ink">{consoleStore.capabilities.maxDynamicOAuthClients}</strong></span>
          <span>TTL Days: <strong class="text-ink">{consoleStore.capabilities.dynamicClientTtlDays}</strong></span>
          <span>Rate Limit: <strong class="text-ink">{consoleStore.capabilities.dcrRateLimitPerMinute}/min</strong></span>
        {/if}
        <button
          type="button"
          onclick={() => consoleStore.setTab('settings')}
          class="cursor-pointer font-mono text-[11px] font-medium text-accent-bright underline underline-offset-2 transition-colors hover:text-ink"
        >
          Manage in Settings →
        </button>
      </div>
    </div>

    {#if consoleStore.capabilities?.enableDynamicClientRegistration && consoleStore.capabilities.registrationEndpoint}
      <div class="mt-2.5 flex flex-wrap items-center gap-2">
        <span class="text-[11px] text-ink-dim">Registration endpoint:</span>
        <code class="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-[11px] text-accent-bright">
          {consoleStore.capabilities.registrationEndpoint}
        </code>
        <button
          type="button"
          onclick={copyRegistrationEndpoint}
          aria-label="Copy DCR registration endpoint"
          class="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-surface px-2 py-0.5 text-[11px] font-medium text-ink-muted hover:border-accent/50 hover:text-accent-bright"
        >
          {#if endpointCopied}
            <Check class="h-3 w-3 text-emerald-400" />
            Copied
          {:else}
            <Copy class="h-3 w-3" />
            Copy
          {/if}
        </button>
      </div>
    {:else if consoleStore.capabilities && !consoleStore.capabilities.enableDynamicClientRegistration}
      <p class="mt-1.5 text-[11px] text-ink-dim">
        Fail-closed by default. Enable live in Settings or set
        <code class="font-mono text-ink-muted">Muara__Auth__EnableDynamicClientRegistration=true</code>
        to expose <code class="font-mono text-ink-muted">POST /oauth/register</code>.
      </p>
    {/if}
  </div>

  {#if consoleStore.oauthClients.length === 0}
    <div class="px-5 py-10 text-center text-sm text-ink-dim">No OAuth clients registered.</div>
  {:else if filteredClients.length === 0}
    <div class="px-5 py-8 text-center text-xs text-ink-dim">
      No OAuth clients match the current filter.
    </div>
  {:else}
    <div class="divide-y divide-line">
      {#each filteredClients as { client, expired, isInactive, isUnconfigured } (client.clientId)}
        <div class="flex flex-col gap-3 px-5 py-3.5 transition-colors hover:bg-surface-elevated/40 lg:flex-row lg:items-center lg:justify-between">
          <div class="min-w-0 flex-1 space-y-1">
            <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <span class="text-sm font-semibold text-ink">{client.clientName}</span>
              {#if client.revokedUtc}
                <span class="inline-flex items-center gap-1.5 rounded-full border border-rose-500/25 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                  <span class="h-1.5 w-1.5 rounded-full bg-rose-400"></span>
                  Revoked
                </span>
              {:else if expired}
                <span class="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                  <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>
                  Expired
                </span>
              {:else if isUnconfigured}
                <span class="inline-flex items-center gap-1.5 rounded-full border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                  <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>
                  Unconfigured
                </span>
              {:else}
                <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                  <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
                  Active
                </span>
              {/if}
              <span
                class="font-mono text-[11px] text-ink-dim"
                title={client.expiresUtc ? `Expires ${formatDateTime(client.expiresUtc)}` : undefined}
              >
                {formatOAuthClientMeta(client)}
              </span>
              {#each getClientGrants(client) as grant (grant)}
                <span
                  class={[
                    'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium',
                    grant === OAUTH_GRANT_REFRESH_TOKEN
                      ? 'border-accent bg-accent-soft/50 text-accent-bright'
                      : 'border-line-strong bg-canvas text-ink-muted'
                  ]}
                >
                  {grant}
                </span>
              {/each}
            </div>

            <p class="font-mono text-xs text-ink-muted">{client.clientId}</p>

            {#if client.redirectUris.length === 0}
              <p class="text-xs text-amber-300">
                No redirect URIs registered (fail-closed until configured).
              </p>
            {:else}
              <div class="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-ink-dim">
                {#each client.redirectUris as uri (uri)}
                  <span class="max-w-md truncate" title={uri}>{uri}</span>
                {/each}
              </div>
            {/if}
          </div>

          <div class="flex shrink-0 flex-wrap items-center gap-1.5">
            {#if isInactive}
              <button
                type="button"
                onclick={() => {
                  deleteTarget = client;
                }}
                aria-label={`Delete OAuth client ${client.clientName}`}
                title="Delete revoked or expired OAuth client"
                class="inline-flex cursor-pointer items-center justify-center rounded-md border border-line bg-canvas p-1.5 text-ink-muted transition-colors hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-400"
              >
                <Trash2 class="h-3.5 w-3.5" />
              </button>
            {:else}
              {#if !client.isDynamic}
                <button
                  type="button"
                  onclick={() => openEditModal(client)}
                  class="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-line bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong hover:bg-surface-elevated"
                >
                  <Pencil class="h-3 w-3" />
                  Edit
                </button>
              {/if}
              {#if client.hasClientSecret && !client.isDynamic}
                <button
                  type="button"
                  disabled={rotatingClientId === client.clientId}
                  onclick={() => rotateSecret(client)}
                  class="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-line bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink-muted transition-colors hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
                >
                  <RefreshCw class={['h-3 w-3', rotatingClientId === client.clientId && 'animate-spin']} />
                  Rotate Secret
                </button>
              {/if}
              <button
                type="button"
                onclick={() => {
                  revokeTarget = client;
                }}
                class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20"
              >
                Revoke
              </button>
            {/if}
          </div>
        </div>
      {/each}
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
    aria-labelledby="oauth-modal-title"
    class="m-auto w-full max-w-lg rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <div class="min-w-0">
        <h2 id="oauth-modal-title" class="truncate text-base font-semibold text-ink">
          {editingClient ? `Edit OAuth Client — ${editingClient.clientName}` : 'Register OAuth Client'}
        </h2>
        {#if editingClient}
          <p class="mt-0.5 truncate font-mono text-[11px] text-ink-dim">{editingClient.clientId}</p>
        {/if}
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

    <form novalidate onsubmit={submitClient} class="space-y-4 px-6 py-5">
      {#if formError}
        <div
          role="alert"
          class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
        >
          {formError}
        </div>
      {/if}

      <div>
        <label for="oauth-name" class="block text-xs font-medium text-ink-muted">Client name</label>
        <input
          id="oauth-name"
          type="text"
          bind:value={clientName}
          placeholder="Workspace Connector"
          aria-invalid={Boolean(fieldErrors.clientname)}
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
        />
        {#if fieldErrors.clientname}
          <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.clientname}</p>
        {/if}
      </div>

      <div>
        <label for="oauth-redirects" class="block text-xs font-medium text-ink-muted">
          Redirect URIs (one per line)
        </label>
        <textarea
          id="oauth-redirects"
          rows="3"
          bind:value={redirectUrisRaw}
          placeholder="http://127.0.0.1:3000/callback"
          aria-invalid={Boolean(fieldErrors.redirecturis)}
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent"
        ></textarea>
        {#if fieldErrors.redirecturis}
          <p class="mt-1 text-[11px] text-rose-300">{fieldErrors.redirecturis}</p>
        {:else if editingClient && editingClient.redirectUris.length === 0}
          <p class="mt-1 text-[11px] text-ink-dim">
            Saving at least one valid redirect URI flips this client from Unconfigured to Active.
          </p>
        {/if}
      </div>

      <div>
        <label for="oauth-profile" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Allowed profile (optional)
        </label>
        <SearchableSelect
          id="oauth-profile"
          options={profileOptions}
          bind:value={allowedProfileSlug}
          allowEmpty={true}
          emptyLabel="Any profile"
          ariaLabel="OAuth client allowed profile"
        />
      </div>

      <div class="space-y-2.5 rounded-lg border border-line bg-canvas p-3.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold text-ink">Allowed Grant Types</span>
          <span class="font-mono text-[10px] text-ink-dim">OAuth 2.1 / RFC 7591</span>
        </div>

        <label class="flex cursor-not-allowed items-start gap-2.5 text-xs text-ink-muted">
          <input
            type="checkbox"
            checked={true}
            disabled={true}
            aria-label="authorization_code grant type required"
            class="mt-0.5 h-4 w-4 rounded border-line-strong bg-surface-elevated accent-sky-500"
          />
          <div>
            <span class="font-mono font-medium text-ink">authorization_code</span>
            <span
              class="ml-1.5 rounded border border-line-strong bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] text-ink-dim"
            >
              required
            </span>
            <p class="mt-0.5 text-[11px] text-ink-dim">
              PKCE S256 authorization code flow (always enabled).
            </p>
          </div>
        </label>

        <label class="flex cursor-pointer items-start gap-2.5 text-xs text-ink">
          <input
            type="checkbox"
            bind:checked={allowRefreshToken}
            aria-label="Allow refresh_token grant type"
            class="mt-0.5 h-4 w-4 rounded border-line-strong bg-canvas accent-sky-500"
          />
          <div>
            <span class="font-mono font-medium text-ink">refresh_token</span>
            <p class="mt-0.5 text-[11px] text-ink-dim">
              Allow silent token renewal via rotating refresh tokens (mur_rt_*).
            </p>
          </div>
        </label>

        {#if fieldErrors.granttypes}
          <p class="text-[11px] text-rose-300">{fieldErrors.granttypes}</p>
        {/if}
      </div>

      {#if !editingClient}
        <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
          <input
            type="checkbox"
            bind:checked={confidential}
            class="h-4 w-4 rounded border-line bg-canvas accent-sky-500"
          />
          Confidential client (generates rotatable client secret)
        </label>
      {/if}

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
          {#if saving}
            {editingClient ? 'Saving...' : 'Registering...'}
          {:else}
            {editingClient ? 'Save Changes' : 'Register Client'}
          {/if}
        </button>
      </div>
    </form>
  </dialog>
{/if}

<ConfirmDialog
  open={revokeTarget !== null}
  title={revokeTarget ? `Revoke client "${revokeTarget.clientName}"?` : 'Revoke client?'}
  description="All active tokens and unconsumed auth codes belonging to this OAuth client will be revoked immediately."
  confirmLabel="Revoke client"
  busy={actionBusy}
  onConfirm={confirmRevokeClient}
  onCancel={() => {
    revokeTarget = null;
  }}
/>

<ConfirmDialog
  open={deleteTarget !== null}
  title={deleteTarget ? `Delete client "${deleteTarget.clientName}"?` : 'Delete client?'}
  description="This permanently removes the revoked or expired OAuth client and cascades any stale tokens or auth codes."
  confirmLabel="Delete client"
  busy={actionBusy}
  onConfirm={confirmDeleteClient}
  onCancel={() => {
    deleteTarget = null;
  }}
/>
