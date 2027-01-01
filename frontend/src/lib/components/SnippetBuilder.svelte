<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Code2 from '@lucide/svelte/icons/code-2';
  import Copy from '@lucide/svelte/icons/copy';
  import { DEFAULT_PROFILE_SLUG } from '../constants';
  import { copyToClipboard } from '../helpers/format';
  import {
    buildClientConfigSnippet,
    buildEndpointUrl,
    type ClientSnippetFormat
  } from '../helpers/snippets';
  import { consoleStore } from '../state/console.svelte';
  import SearchableSelect, { type SelectOption } from './SearchableSelect.svelte';

  interface Props {
    profileOptions: ReadonlyArray<SelectOption>;
  }

  let { profileOptions }: Props = $props();

  const formatOptions: ReadonlyArray<{ id: ClientSnippetFormat; label: string }> = [
    { id: 'standard', label: 'Standard' },
    { id: 'antigravity', label: 'Antigravity' },
    { id: 'vscode', label: 'VS Code' },
    { id: 'stdio', label: 'Local (--stdio)' }
  ];

  let snippetProfileSlug = $state(DEFAULT_PROFILE_SLUG);
  let snippetFormat = $state<ClientSnippetFormat>('standard');
  let copied = $state(false);
  let resetTimer: number | null = null;

  $effect(() => {
    return () => {
      if (resetTimer !== null) {
        window.clearTimeout(resetTimer);
        resetTimer = null;
      }
    };
  });

  const selectedProfile = $derived(
    consoleStore.profiles.find((p) => p.slug === snippetProfileSlug) ??
      consoleStore.profiles.find((p) => p.isDefault) ??
      consoleStore.profiles[0] ??
      null
  );

  const snippetUrl = $derived(
    buildEndpointUrl(
      consoleStore.overview?.publicBaseUrl,
      consoleStore.overview?.publicPort,
      selectedProfile?.endpointPath ?? '/mcp'
    )
  );

  const snippetText = $derived(
    buildClientConfigSnippet(
      snippetFormat,
      selectedProfile && !selectedProfile.isDefault ? `muara-${selectedProfile.slug}` : 'muara',
      snippetUrl,
      selectedProfile?.slug ?? DEFAULT_PROFILE_SLUG
    )
  );

  async function copySnippet(): Promise<void> {
    const ok = await copyToClipboard(snippetText);
    if (!ok) return;
    copied = true;
    if (resetTimer !== null) window.clearTimeout(resetTimer);
    resetTimer = window.setTimeout(() => {
      copied = false;
      resetTimer = null;
    }, 2000);
  }
</script>

<section class="rounded-xl border border-line bg-surface p-5">
  <div class="flex flex-wrap items-start justify-between gap-4">
    <div class="flex items-center gap-2.5">
      <Code2 class="h-4 w-4 shrink-0 text-accent-bright" />
      <div>
        <h2 class="text-sm font-semibold text-ink">Client Configuration Snippet</h2>
        <p class="text-xs text-ink-dim">
          {#if snippetFormat === 'stdio'}
            Local stdio gateway configuration — runs <code class="text-ink">muara</code> without opening HTTP ports.
          {:else if snippetFormat === 'antigravity'}
            Antigravity Desktop Streamable HTTP schema using <code class="text-ink">serverUrl</code> and placeholder <code class="text-ink">&lt;YOUR_PAT&gt;</code>.
          {:else}
            Copy-ready JSON using placeholder <code class="text-ink">&lt;YOUR_PAT&gt;</code> — live tokens are never embedded.
          {/if}
        </p>
      </div>
    </div>

    <button
      type="button"
      onclick={copySnippet}
      class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink transition-colors hover:border-accent/50 hover:text-accent-bright"
    >
      {#if copied}
        <Check class="h-3.5 w-3.5 text-emerald-400" />
        Copied
      {:else}
        <Copy class="h-3.5 w-3.5" />
        Copy JSON
      {/if}
    </button>
  </div>

  <div class="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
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
      <div
        role="group"
        aria-label="Snippet format"
        class="grid grid-cols-2 gap-1 rounded-lg border border-line bg-canvas p-1 sm:grid-cols-4"
      >
        {#each formatOptions as fmt (fmt.id)}
          <button
            type="button"
            aria-pressed={snippetFormat === fmt.id}
            onclick={() => {
              snippetFormat = fmt.id;
            }}
            class={[
              'cursor-pointer rounded-md px-2 py-1.5 text-xs font-medium transition-colors',
              snippetFormat === fmt.id
                ? 'bg-accent/20 text-accent-bright'
                : 'text-ink-muted hover:text-ink'
            ]}
          >
            {fmt.label}
          </button>
        {/each}
      </div>
    </div>
  </div>

  <pre
    class="muara-scroll mt-4 overflow-x-auto rounded-lg border border-line bg-canvas p-4 font-mono text-xs leading-relaxed text-zinc-200">{snippetText}</pre>
</section>
