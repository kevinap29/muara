<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Code2 from '@lucide/svelte/icons/code-2';
  import Copy from '@lucide/svelte/icons/copy';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Shield from '@lucide/svelte/icons/shield';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import X from '@lucide/svelte/icons/x';
  import type { Attachment } from 'svelte/attachments';
  import { api } from '../api';
  import { DEFAULT_PROFILE_SLUG } from '../constants';
  import {
    copyToClipboard,
    extractErrorMessage,
    formatDateTime,
    formatRelativeTime,
    isPatExpired
  } from '../helpers/format';
  import {
    buildClientConfigSnippet,
    buildEndpointUrl,
    type ClientSnippetFormat
  } from '../helpers/snippets';
  import { consoleStore } from '../state/console.svelte';
  import type { OAuthClientDto, PatDto } from '../types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  let patModalOpen = $state(false);
  let patName = $state('');
  let patProfileSlug = $state('');
  let patExpiresLocal = $state('');
  let patSaving = $state(false);
  let patFormError = $state<string | null>(null);

  let oauthModalOpen = $state(false);
  let oauthClientName = $state('');
  let oauthRedirectUrisRaw = $state('');
  let oauthAllowedProfileSlug = $state('');
  let oauthConfidential = $state(false);
  let oauthSaving = $state(false);
  let oauthFormError = $state<string | null>(null);

  let rotatingClientId = $state<string | null>(null);
  let revokePatTarget = $state.raw<PatDto | null>(null);
  let revokeClientTarget = $state.raw<OAuthClientDto | null>(null);
  let revoking = $state(false);

  let snippetProfileSlug = $state(DEFAULT_PROFILE_SLUG);
  let snippetFormat = $state<ClientSnippetFormat>('standard');
  let snippetCopied = $state(false);
  let snippetTimer: number | null = null;
  let endpointCopied = $state(false);
  let endpointTimer: number | null = null;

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

  $effect(() => {
    return () => {
      if (snippetTimer !== null) {
        window.clearTimeout(snippetTimer);
        snippetTimer = null;
      }
      if (endpointTimer !== null) {
        window.clearTimeout(endpointTimer);
        endpointTimer = null;
      }
    };
  });

  const profileOptions = $derived<SelectOption[]>(
    consoleStore.profiles.map((p) => ({
      value: p.slug,
      label: p.displayName,
      hint: p.endpointPath
    }))
  );

  const selectedSnippetProfile = $derived(
    consoleStore.profiles.find((p) => p.slug === snippetProfileSlug) ??
      consoleStore.profiles.find((p) => p.isDefault) ??
      consoleStore.profiles[0] ??
      null
  );

  const snippetUrl = $derived(
    buildEndpointUrl(
      consoleStore.overview?.publicBaseUrl,
      consoleStore.overview?.publicPort,
      selectedSnippetProfile?.endpointPath ?? '/mcp'
    )
  );

  const snippetText = $derived(
    buildClientConfigSnippet(
      snippetFormat,
      selectedSnippetProfile && !selectedSnippetProfile.isDefault
        ? `muara-${selectedSnippetProfile.slug}`
        : 'muara',
      snippetUrl,
      selectedSnippetProfile?.slug ?? DEFAULT_PROFILE_SLUG
    )
  );

  function openPatModal(): void {
    patName = '';
    patProfileSlug = '';
    patExpiresLocal = '';
    patFormError = null;
    patModalOpen = true;
  }

  function openOAuthModal(): void {
    oauthClientName = '';
    oauthRedirectUrisRaw = '';
    oauthAllowedProfileSlug = '';
    oauthConfidential = false;
    oauthFormError = null;
    oauthModalOpen = true;
  }

  async function submitPat(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (patSaving) return;

    const name = patName.trim();
    if (!name) {
      patFormError = 'Token name is required.';
      return;
    }

    let expiresUtc: string | null = null;
    if (patExpiresLocal) {
      const parsed = new Date(patExpiresLocal);
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        patFormError = 'Expiration timestamp must be in the future.';
        return;
      }
      expiresUtc = parsed.toISOString();
    }

    patSaving = true;
    patFormError = null;
    try {
      const result = await api.createPat({
        name,
        profileSlug: patProfileSlug.trim() || null,
        expiresUtc
      });
      patModalOpen = false;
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
      patFormError = extractErrorMessage(err);
    } finally {
      patSaving = false;
    }
  }

  async function confirmRevokePat(): Promise<void> {
    if (!revokePatTarget || revoking) return;
    revoking = true;
    const target = revokePatTarget;
    try {
      await api.revokePat(target.id);
      revokePatTarget = null;
      await consoleStore.refreshPats();
      consoleStore.pushToast('success', `Revoked PAT "${target.name}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      revoking = false;
    }
  }

  async function submitOAuthClient(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (oauthSaving) return;

    const clientName = oauthClientName.trim();
    if (!clientName) {
      oauthFormError = 'Client name is required.';
      return;
    }

    const redirectUris = oauthRedirectUrisRaw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (redirectUris.length === 0 || redirectUris.length > 20) {
      oauthFormError = 'Provide between 1 and 20 exact redirect URIs (one per line).';
      return;
    }

    oauthSaving = true;
    oauthFormError = null;
    try {
      const result = await api.createOAuthClient({
        clientName,
        redirectUris,
        allowedProfileSlug: oauthAllowedProfileSlug.trim() || null,
        confidential: oauthConfidential
      });
      oauthModalOpen = false;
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
    } catch (err) {
      oauthFormError = extractErrorMessage(err);
    } finally {
      oauthSaving = false;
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
    if (!revokeClientTarget || revoking) return;
    revoking = true;
    const target = revokeClientTarget;
    try {
      await api.revokeOAuthClient(target.clientId);
      revokeClientTarget = null;
      await consoleStore.refreshOAuthClients();
      consoleStore.pushToast('success', `Revoked OAuth client "${target.clientName}".`);
    } catch (err) {
      consoleStore.pushToast('error', extractErrorMessage(err));
    } finally {
      revoking = false;
    }
  }

  async function copySnippet(): Promise<void> {
    const ok = await copyToClipboard(snippetText);
    if (!ok) return;
    snippetCopied = true;
    if (snippetTimer !== null) window.clearTimeout(snippetTimer);
    snippetTimer = window.setTimeout(() => {
      snippetCopied = false;
      snippetTimer = null;
    }, 2000);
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
</script>

<div class="space-y-6">
  <!-- Section 1: Personal Access Tokens -->
  <section class="overflow-hidden rounded-xl border border-line bg-surface">
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
      <div class="flex items-center gap-2.5">
        <KeyRound class="h-4 w-4 text-accent-bright" />
        <div>
          <h2 class="text-sm font-semibold text-ink">Personal Access Tokens (PATs)</h2>
          <p class="text-xs text-ink-dim">
            Issue flexible tokens or pin them to a single virtual profile.
          </p>
        </div>
      </div>
      <button
        type="button"
        onclick={openPatModal}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-accent-bright"
      >
        <Plus class="h-3.5 w-3.5" />
        Create PAT
      </button>
    </div>

    {#if consoleStore.pats.length === 0}
      <div class="px-5 py-10 text-center text-sm text-ink-dim">No personal access tokens issued yet.</div>
    {:else}
      <div class="muara-scroll overflow-x-auto">
        <table class="w-full min-w-[720px] border-collapse text-left text-xs">
          <thead class="border-b border-line bg-canvas/60 uppercase tracking-wider text-ink-dim">
            <tr>
              <th class="px-4 py-3">Name</th>
              <th class="px-4 py-3">Prefix</th>
              <th class="px-4 py-3">Scope</th>
              <th class="px-4 py-3">Status</th>
              <th class="px-4 py-3">Last used</th>
              <th class="px-4 py-3">Expires</th>
              <th class="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            {#each consoleStore.pats as pat (pat.id)}
              <tr class="hover:bg-surface-elevated/50">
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
                    <span class="rounded-full border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-zinc-400">
                      Revoked
                    </span>
                  {:else if isPatExpired(pat.expiresUtc)}
                    <span class="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                      Expired
                    </span>
                  {:else}
                    <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
                      Active
                    </span>
                  {/if}
                </td>
                <td class="px-4 py-3 text-ink-dim">{formatRelativeTime(pat.lastUsedUtc)}</td>
                <td class="px-4 py-3 font-mono text-ink-dim">{formatDateTime(pat.expiresUtc)}</td>
                <td class="px-4 py-3 text-right">
                  {#if !pat.revokedUtc}
                    <button
                      type="button"
                      onclick={() => {
                        revokePatTarget = pat;
                      }}
                      class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-canvas px-2.5 py-1 text-ink-muted hover:border-rose-500/50 hover:text-rose-400"
                    >
                      <Trash2 class="h-3 w-3" />
                      Revoke
                    </button>
                  {:else}
                    <span class="text-ink-dim">—</span>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <!-- Section 2: OAuth Clients & Dynamic Client Registration -->
  <section class="overflow-hidden rounded-xl border border-line bg-surface">
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
      <div class="flex items-center gap-2.5">
        <Shield class="h-4 w-4 text-accent-bright" />
        <div>
          <h2 class="text-sm font-semibold text-ink">OAuth Clients</h2>
          <p class="text-xs text-ink-dim">
            Static and RFC 7591 dynamic OAuth 2.1 clients with PKCE S256 and exact redirect URI allowlists.
          </p>
        </div>
      </div>
      <button
        type="button"
        onclick={openOAuthModal}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-accent-bright"
      >
        <Plus class="h-3.5 w-3.5" />
        Register Client
      </button>
    </div>

    <!-- DCR Status Summary -->
    <div class="border-b border-line bg-canvas/50 px-5 py-3.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <span class="text-xs font-medium text-ink">Dynamic Client Registration (RFC 7591)</span>
          {#if consoleStore.capabilities?.enableDynamicClientRegistration}
            <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
              Enabled
            </span>
          {:else if consoleStore.capabilities}
            <span class="rounded-full border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-400">
              Disabled
            </span>
          {:else}
            <span class="rounded-full border border-line bg-surface px-2 py-0.5 text-[11px] text-ink-dim">
              Unavailable
            </span>
          {/if}
        </div>

        {#if consoleStore.capabilities}
          <div class="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-muted tabular-nums">
            <span>Max Clients: <strong class="text-ink">{consoleStore.capabilities.maxDynamicOAuthClients}</strong></span>
            <span>TTL Days: <strong class="text-ink">{consoleStore.capabilities.dynamicClientTtlDays}</strong></span>
            <span>Rate Limit: <strong class="text-ink">{consoleStore.capabilities.dcrRateLimitPerMinute}/min</strong></span>
          </div>
        {/if}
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
          Fail-closed by default. Set
          <code class="font-mono text-ink-muted">Muara__Auth__EnableDynamicClientRegistration=true</code>
          to enable <code class="font-mono text-ink-muted">POST /oauth/register</code>.
        </p>
      {/if}
    </div>

    {#if consoleStore.oauthClients.length === 0}
      <div class="px-5 py-10 text-center text-sm text-ink-dim">No OAuth clients registered.</div>
    {:else}
      <div class="divide-y divide-line">
        {#each consoleStore.oauthClients as client (client.clientId)}
          <div class="flex flex-col gap-3 px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
            <div class="min-w-0 flex-1 space-y-1.5">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-semibold text-ink">{client.clientName}</span>
                {#if client.revokedUtc}
                  <span class="rounded-full border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-400">
                    Revoked
                  </span>
                {:else if isPatExpired(client.expiresUtc ?? null)}
                  <span class="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                    Expired
                  </span>
                {:else}
                  <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                    Active
                  </span>
                {/if}
                <span
                  class={[
                    'rounded-full border px-2 py-0.5 text-[11px] font-medium',
                    client.isDynamic
                      ? 'border-violet-500/30 bg-violet-500/10 text-violet-300'
                      : 'border-line bg-canvas text-ink-muted'
                  ]}
                >
                  {client.isDynamic ? 'DCR' : 'Static'}
                </span>
                <span
                  class={[
                    'rounded-full border px-2 py-0.5 text-[11px]',
                    client.hasClientSecret
                      ? 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                      : 'border-line bg-canvas text-ink-muted'
                  ]}
                >
                  {client.hasClientSecret ? 'Confidential' : 'Public PKCE'}
                </span>
                <span class="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
                  {!client.isDynamic &&
                  client.hasClientSecret &&
                  client.tokenEndpointAuthMethod === 'none'
                    ? 'legacy'
                    : client.tokenEndpointAuthMethod || 'none'}
                </span>
                {#if client.allowedProfileSlug}
                  <span class="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-accent-bright">
                    profile: {client.allowedProfileSlug}
                  </span>
                {/if}
              </div>

              <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
                <p class="font-mono text-xs text-ink-muted">{client.clientId}</p>
                {#if client.expiresUtc}
                  <p class="font-mono text-[11px] text-ink-dim">
                    Expires: {formatDateTime(client.expiresUtc)}
                  </p>
                {/if}
              </div>

              {#if client.redirectUris.length === 0}
                <p class="text-xs text-amber-300">
                  No redirect URIs registered (fail-closed until configured).
                </p>
              {:else}
                <div class="flex flex-wrap gap-1.5 pt-0.5">
                  {#each client.redirectUris as uri (uri)}
                    <span class="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-[11px] text-ink-dim">
                      {uri}
                    </span>
                  {/each}
                </div>
              {/if}
            </div>

            {#if !client.revokedUtc}
              <div class="flex shrink-0 items-center gap-2">
                {#if client.hasClientSecret && !client.isDynamic}
                  <button
                    type="button"
                    disabled={rotatingClientId === client.clientId}
                    onclick={() => rotateSecret(client)}
                    class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink hover:border-accent/50 hover:text-accent-bright disabled:opacity-50"
                  >
                    <RefreshCw class={['h-3.5 w-3.5', rotatingClientId === client.clientId && 'animate-spin']} />
                    Rotate Secret
                  </button>
                {/if}
                <button
                  type="button"
                  onclick={() => {
                    revokeClientTarget = client;
                  }}
                  class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink-muted hover:border-rose-500/50 hover:text-rose-400"
                >
                  <Trash2 class="h-3.5 w-3.5" />
                  Revoke
                </button>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>

  <!-- Section 3: Client Configuration Snippet Builder -->
  <section class="rounded-xl border border-line bg-surface p-5">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-center gap-2.5">
        <Code2 class="h-4 w-4 text-accent-bright" />
        <div>
          <h2 class="text-sm font-semibold text-ink">Client Configuration Snippet</h2>
          <p class="text-xs text-ink-dim">
            {#if snippetFormat === 'stdio'}
              Local stdio gateway configuration — runs <code class="text-ink">muara</code> without opening HTTP ports.
            {:else}
              Copy-ready JSON using placeholder <code class="text-ink">&lt;YOUR_PAT&gt;</code> — live tokens are never embedded.
            {/if}
          </p>
        </div>
      </div>

      <button
        type="button"
        onclick={copySnippet}
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink hover:border-accent/50 hover:text-accent-bright"
      >
        {#if snippetCopied}
          <Check class="h-3.5 w-3.5 text-emerald-400" />
          Copied
        {:else}
          <Copy class="h-3.5 w-3.5" />
          Copy JSON
        {/if}
      </button>
    </div>

    <div class="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div>
        <label for="snippet-profile" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Target profile
        </label>
        <SearchableSelect
          id="snippet-profile"
          options={profileOptions}
          bind:value={snippetProfileSlug}
          allowEmpty={false}
          placeholder="Select profile..."
          ariaLabel="Target profile for config snippet"
        />
      </div>

      <div>
        <span class="mb-1.5 block text-xs font-medium text-ink-muted">Format</span>
        <div class="grid grid-cols-3 gap-1 rounded-lg border border-line bg-canvas p-1">
          <button
            type="button"
            onclick={() => {
              snippetFormat = 'standard';
            }}
            class={[
              'cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
              snippetFormat === 'standard'
                ? 'bg-accent/20 text-accent-bright'
                : 'text-ink-muted hover:text-ink'
            ]}
          >
            Standard
          </button>
          <button
            type="button"
            onclick={() => {
              snippetFormat = 'vscode';
            }}
            class={[
              'cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
              snippetFormat === 'vscode'
                ? 'bg-accent/20 text-accent-bright'
                : 'text-ink-muted hover:text-ink'
            ]}
          >
            VS Code
          </button>
          <button
            type="button"
            onclick={() => {
              snippetFormat = 'stdio';
            }}
            class={[
              'cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
              snippetFormat === 'stdio'
                ? 'bg-accent/20 text-accent-bright'
                : 'text-ink-muted hover:text-ink'
            ]}
          >
            Local (--stdio)
          </button>
        </div>
      </div>
    </div>

    <pre class="muara-scroll mt-4 overflow-x-auto rounded-lg border border-line bg-canvas p-4 font-mono text-xs leading-relaxed text-zinc-200">{snippetText}</pre>
  </section>
</div>

<!-- Create PAT Modal -->
{#if patModalOpen}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      if (!patSaving) patModalOpen = false;
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget && !patSaving) patModalOpen = false;
    }}
    aria-labelledby="pat-modal-title"
    class="m-auto w-full max-w-md rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <h2 id="pat-modal-title" class="text-base font-semibold text-ink">Create Personal Access Token</h2>
      <button
        type="button"
        onclick={() => {
          if (!patSaving) patModalOpen = false;
        }}
        aria-label="Close modal"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <form onsubmit={submitPat} class="space-y-4 px-6 py-5">
      {#if patFormError}
        <div
          role="alert"
          class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
        >
          {patFormError}
        </div>
      {/if}

      <div>
        <label for="pat-name" class="block text-xs font-medium text-ink-muted">Token name</label>
        <input
          id="pat-name"
          type="text"
          bind:value={patName}
          placeholder="Desktop Agent"
          required
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
        />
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
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink focus:border-accent focus:outline-none"
        />
      </div>

      <div class="flex items-center justify-end gap-2.5 border-t border-line pt-4">
        <button
          type="button"
          disabled={patSaving}
          onclick={() => {
            patModalOpen = false;
          }}
          class="cursor-pointer rounded-lg border border-line px-4 py-2 text-sm font-medium text-ink-muted hover:text-ink disabled:opacity-50"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={patSaving}
          class="cursor-pointer rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-accent-bright disabled:opacity-50"
        >
          {patSaving ? 'Creating...' : 'Create PAT'}
        </button>
      </div>
    </form>
  </dialog>
{/if}

<!-- Create OAuth Client Modal -->
{#if oauthModalOpen}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      if (!oauthSaving) oauthModalOpen = false;
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget && !oauthSaving) oauthModalOpen = false;
    }}
    aria-labelledby="oauth-modal-title"
    class="m-auto w-full max-w-lg rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-center justify-between border-b border-line px-6 py-4">
      <h2 id="oauth-modal-title" class="text-base font-semibold text-ink">Register OAuth Client</h2>
      <button
        type="button"
        onclick={() => {
          if (!oauthSaving) oauthModalOpen = false;
        }}
        aria-label="Close modal"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    <form onsubmit={submitOAuthClient} class="space-y-4 px-6 py-5">
      {#if oauthFormError}
        <div
          role="alert"
          class="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
        >
          {oauthFormError}
        </div>
      {/if}

      <div>
        <label for="oauth-name" class="block text-xs font-medium text-ink-muted">Client name</label>
        <input
          id="oauth-name"
          type="text"
          bind:value={oauthClientName}
          placeholder="Workspace Connector"
          required
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
        />
      </div>

      <div>
        <label for="oauth-redirects" class="block text-xs font-medium text-ink-muted">
          Redirect URIs (one per line)
        </label>
        <textarea
          id="oauth-redirects"
          rows="3"
          bind:value={oauthRedirectUrisRaw}
          placeholder="http://127.0.0.1:3000/callback"
          required
          class="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
        ></textarea>
      </div>

      <div>
        <label for="oauth-profile" class="mb-1.5 block text-xs font-medium text-ink-muted">
          Allowed profile (optional)
        </label>
        <SearchableSelect
          id="oauth-profile"
          options={profileOptions}
          bind:value={oauthAllowedProfileSlug}
          allowEmpty={true}
          emptyLabel="Any profile"
          ariaLabel="OAuth client allowed profile"
        />
      </div>

      <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
        <input
          type="checkbox"
          bind:checked={oauthConfidential}
          class="h-4 w-4 rounded border-line bg-canvas accent-sky-500"
        />
        Confidential client (generates rotatable client secret)
      </label>

      <div class="flex items-center justify-end gap-2.5 border-t border-line pt-4">
        <button
          type="button"
          disabled={oauthSaving}
          onclick={() => {
            oauthModalOpen = false;
          }}
          class="cursor-pointer rounded-lg border border-line px-4 py-2 text-sm font-medium text-ink-muted hover:text-ink disabled:opacity-50"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={oauthSaving}
          class="cursor-pointer rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-accent-bright disabled:opacity-50"
        >
          {oauthSaving ? 'Registering...' : 'Register Client'}
        </button>
      </div>
    </form>
  </dialog>
{/if}

<ConfirmDialog
  open={revokePatTarget !== null}
  title={revokePatTarget ? `Revoke PAT "${revokePatTarget.name}"?` : 'Revoke PAT?'}
  description="Clients presenting this token will immediately receive 401 Unauthorized."
  confirmLabel="Revoke PAT"
  busy={revoking}
  onConfirm={confirmRevokePat}
  onCancel={() => {
    revokePatTarget = null;
  }}
/>

<ConfirmDialog
  open={revokeClientTarget !== null}
  title={revokeClientTarget ? `Revoke client "${revokeClientTarget.clientName}"?` : 'Revoke client?'}
  description="All active tokens and unconsumed auth codes belonging to this OAuth client will be revoked immediately."
  confirmLabel="Revoke client"
  busy={revoking}
  onConfirm={confirmRevokeClient}
  onCancel={() => {
    revokeClientTarget = null;
  }}
/>
