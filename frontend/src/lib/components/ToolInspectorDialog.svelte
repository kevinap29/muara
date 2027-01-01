<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import Search from '@lucide/svelte/icons/search';
  import X from '@lucide/svelte/icons/x';
  import { api } from '../api';
  import { modalLifecycle } from '../helpers/dialog';
  import {
    copyToClipboard,
    extractErrorMessage,
    formatDateTime,
    formatJsonPreview,
    formatRelativeTime,
    getHealthDotClasses,
    getHealthLabel,
    getTransportBadgeClasses,
    getTransportLabel,
    pluralize
  } from '../helpers/format';
  import { consoleStore } from '../state/console.svelte';
  import type { UpstreamDto, UpstreamToolsResponseDto } from '../types';

  interface Props {
    upstream: UpstreamDto | null;
    onClose: () => void;
  }

  let { upstream, onClose }: Props = $props();

  let data = $state.raw<UpstreamToolsResponseDto | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let search = $state('');
  let copiedKey = $state<string | null>(null);

  let activeAbort: AbortController | null = null;
  let copyTimer: number | null = null;

  const healthState = $derived(data?.healthState ?? upstream?.healthState ?? 'unknown');
  const lastChecked = $derived(data?.lastCheckedUtc ?? upstream?.lastCheckedUtc ?? null);
  const tools = $derived(data?.tools ?? []);

  const filteredTools = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? tools.filter(
          (tool) =>
            tool.name.toLowerCase().includes(q) || (tool.description ?? '').toLowerCase().includes(q)
        )
      : tools;
    return list.map((tool) => ({
      tool,
      formattedSchema: tool.inputSchemaJson ? formatJsonPreview(tool.inputSchemaJson) : ''
    }));
  });

  const relativeChecked = $derived.by(() => {
    void consoleStore.relativeTimeTick;
    return formatRelativeTime(lastChecked);
  });

  $effect(() => {
    const current = upstream;
    if (!current) {
      resetLocalState();
      return;
    }

    search = '';
    copiedKey = null;
    void loadTools(current);

    return () => {
      activeAbort?.abort();
      activeAbort = null;
      if (copyTimer !== null) {
        window.clearTimeout(copyTimer);
        copyTimer = null;
      }
    };
  });

  function resetLocalState(): void {
    activeAbort?.abort();
    activeAbort = null;
    if (copyTimer !== null) {
      window.clearTimeout(copyTimer);
      copyTimer = null;
    }
    data = null;
    loading = false;
    error = null;
    search = '';
    copiedKey = null;
  }

  async function loadTools(target: UpstreamDto): Promise<void> {
    activeAbort?.abort();
    const controller = new AbortController();
    activeAbort = controller;
    loading = true;
    error = null;
    data = null;

    try {
      const response = await api.getUpstreamTools(target.id || target.slug, controller.signal);
      if (controller.signal.aborted) return;
      data = response;
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      error = extractErrorMessage(err);
    } finally {
      if (!controller.signal.aborted) {
        loading = false;
      }
    }
  }

  function handleClose(): void {
    resetLocalState();
    onClose();
  }

  async function copyValue(key: string, value: string): Promise<void> {
    const ok = await copyToClipboard(value);
    if (!ok) return;
    copiedKey = key;
    if (copyTimer !== null) window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      copiedKey = null;
      copyTimer = null;
    }, 1800);
  }
</script>

{#if upstream}
  <dialog
    {@attach modalLifecycle}
    oncancel={(e) => {
      e.preventDefault();
      handleClose();
    }}
    onclick={(e) => {
      if (e.target === e.currentTarget) handleClose();
    }}
    aria-labelledby="tool-inspector-title"
    class="m-auto w-full max-w-2xl rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
      <div class="min-w-0">
        <div class="flex flex-wrap items-center gap-2">
          <h2 id="tool-inspector-title" class="truncate text-base font-semibold text-ink">
            Tool Inspector — {upstream.displayName}
          </h2>
          <span class="font-mono text-xs text-ink-dim">{upstream.slug}</span>
          <span
            class={[
              'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none',
              getTransportBadgeClasses(upstream.transportType)
            ]}
          >
            {getTransportLabel(upstream.transportType)}
          </span>
        </div>
        <div class="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-ink-dim">
          <span class="inline-flex items-center gap-1.5 text-ink-muted">
            <span class={['h-1.5 w-1.5 rounded-full', getHealthDotClasses(healthState)]}></span>
            {getHealthLabel(healthState)}
          </span>
          <span>·</span>
          <span class="font-mono tabular-nums">
            {loading && data === null
              ? `${upstream.discoveredToolCount} cached`
              : pluralize(tools.length, 'tool')}
          </span>
          <span>·</span>
          <span title={`Last probed / checked: ${formatDateTime(lastChecked)}`}>
            Checked {relativeChecked}
          </span>
        </div>
      </div>
      <button
        type="button"
        onclick={handleClose}
        aria-label="Close tool inspector"
        class="cursor-pointer rounded-lg p-1.5 text-ink-dim hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    {#if !loading && !error && tools.length > 5}
      <div class="border-b border-line bg-canvas/40 px-6 py-3">
        <div class="relative">
          <Search
            class="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-dim"
          />
          <input
            type="search"
            bind:value={search}
            placeholder="Filter tools by name or description..."
            aria-label="Filter discovered tools"
            class="w-full rounded-lg border border-line bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-dim focus:border-accent"
          />
        </div>
      </div>
    {/if}

    <div class="muara-scroll max-h-[65vh] overflow-y-auto px-6 py-2">
      {#if loading}
        <div class="py-12 text-center text-sm text-ink-dim">Loading discovered tools...</div>
      {:else if error}
        <div
          role="alert"
          class="my-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span>{error}</span>
          <button
            type="button"
            onclick={() => {
              if (upstream) void loadTools(upstream);
            }}
            class="cursor-pointer rounded-md border border-rose-500/40 px-2.5 py-1 font-medium text-rose-100 hover:bg-rose-500/20"
          >
            Retry
          </button>
        </div>
      {:else if tools.length === 0}
        <div class="py-12 text-center">
          <p class="text-sm text-ink-muted">No tools discovered for this upstream.</p>
          <p class="mt-1 text-xs text-ink-dim">
            {#if healthState === 'paused'}
              Upstream is paused. Enable and refresh to discover tools.
            {:else if healthState === 'offline'}
              Upstream is currently offline. Check connectivity and refresh.
            {:else}
              Refresh the upstream connection to update its cached tool snapshot.
            {/if}
          </p>
        </div>
      {:else if filteredTools.length === 0}
        <div class="py-10 text-center text-xs text-ink-dim">
          No tools match "{search.trim()}".
        </div>
      {:else}
        <ul class="divide-y divide-line">
          {#each filteredTools as { tool, formattedSchema } (tool.name)}
            <li class="space-y-2 py-3.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex min-w-0 items-center gap-2">
                  <code class="truncate font-mono text-sm font-semibold text-accent-bright">
                    {tool.name}
                  </code>
                  <button
                    type="button"
                    onclick={() => copyValue(`name:${tool.name}`, tool.name)}
                    aria-label={`Copy tool name ${tool.name}`}
                    title="Copy tool name"
                    class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-ink-dim hover:bg-surface-elevated hover:text-ink"
                  >
                    {#if copiedKey === `name:${tool.name}`}
                      <Check class="h-3 w-3 text-emerald-400" />
                    {:else}
                      <Copy class="h-3 w-3" />
                    {/if}
                  </button>
                </div>

                {#if tool.readOnlyHint === true || tool.destructiveHint === true || tool.openWorldHint === true}
                  <div class="flex shrink-0 flex-wrap items-center gap-1.5">
                    {#if tool.readOnlyHint === true}
                      <span
                        class="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300"
                      >
                        read-only
                      </span>
                    {/if}
                    {#if tool.destructiveHint === true}
                      <span
                        class="rounded border border-rose-500/25 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-300"
                      >
                        destructive
                      </span>
                    {/if}
                    {#if tool.openWorldHint === true}
                      <span
                        class="rounded border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300"
                      >
                        open-world
                      </span>
                    {/if}
                  </div>
                {/if}
              </div>

              {#if tool.description}
                <p class="text-xs leading-relaxed text-ink-muted">{tool.description}</p>
              {/if}

              {#if tool.inputSchemaJson || tool.inputSchemaTruncated}
                <details class="group pt-0.5">
                  <summary
                    class="cursor-pointer select-none text-xs font-medium text-ink-dim transition-colors hover:text-accent-bright"
                  >
                    Inspect inputSchema
                  </summary>
                  {#if tool.inputSchemaTruncated}
                    <p
                      class="mt-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200"
                    >
                      Schema preview truncated because it exceeds the inspection size limit.
                    </p>
                  {:else if formattedSchema}
                    <div class="mt-2 overflow-hidden rounded-md border border-line bg-canvas">
                      <div
                        class="flex items-center justify-between gap-2 border-b border-line bg-surface-elevated px-3 py-1.5"
                      >
                        <span class="font-mono text-[11px] text-ink-dim">
                          inputSchema (JSON Schema 2020-12)
                        </span>
                        <button
                          type="button"
                          onclick={() => copyValue(`schema:${tool.name}`, formattedSchema)}
                          aria-label={`Copy input schema JSON for ${tool.name}`}
                          class="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-canvas px-2 py-0.5 text-[11px] font-medium text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
                        >
                          {#if copiedKey === `schema:${tool.name}`}
                            <Check class="h-3 w-3 text-emerald-400" />
                            Copied
                          {:else}
                            <Copy class="h-3 w-3" />
                            Copy JSON
                          {/if}
                        </button>
                      </div>
                      <pre
                        class="muara-scroll max-h-64 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-zinc-200">{formattedSchema}</pre>
                    </div>
                  {/if}
                </details>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </div>

    <div class="flex items-center justify-end border-t border-line bg-surface-elevated px-6 py-3">
      <button
        type="button"
        onclick={handleClose}
        class="cursor-pointer rounded-md border border-line bg-canvas px-3 py-1.5 text-xs font-medium text-ink transition-colors hover:border-line-strong"
      >
        Close
      </button>
    </div>
  </dialog>
{/if}
