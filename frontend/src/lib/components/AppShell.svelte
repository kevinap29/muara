<script lang="ts">
  import Activity from '@lucide/svelte/icons/activity';
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Layers from '@lucide/svelte/icons/layers';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import LogOut from '@lucide/svelte/icons/log-out';
  import Menu from '@lucide/svelte/icons/menu';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Server from '@lucide/svelte/icons/server';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import X from '@lucide/svelte/icons/x';
  import type { Snippet } from 'svelte';
  import type { Attachment } from 'svelte/attachments';
  import { consoleStore } from '../state/console.svelte';
  import type { TabId } from '../types';
  import BrandLogo from './BrandLogo.svelte';

  interface Props {
    children: Snippet;
  }

  let { children }: Props = $props();
  let mobileMenuOpen = $state(false);
  let lastFocusedBeforeDrawer: HTMLElement | null = null;

  const drawerLifecycle: Attachment<HTMLDivElement> = (node) => {
    const closeBtn = node.querySelector<HTMLElement>('[data-drawer-close]');
    closeBtn?.focus();
    const handleKeydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeMobileDrawer();
      }
    };
    window.addEventListener('keydown', handleKeydown);
    return () => {
      window.removeEventListener('keydown', handleKeydown);
      lastFocusedBeforeDrawer?.focus();
      lastFocusedBeforeDrawer = null;
    };
  };

  function openMobileDrawer(): void {
    lastFocusedBeforeDrawer =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    mobileMenuOpen = true;
  }

  function closeMobileDrawer(): void {
    mobileMenuOpen = false;
  }

  const navItems: ReadonlyArray<{ id: TabId; label: string; description: string }> = [
    { id: 'overview', label: 'Overview', description: 'Health & gateway metrics' },
    { id: 'upstreams', label: 'Upstreams', description: 'Remote servers & secrets' },
    { id: 'profiles', label: 'Profiles', description: 'Virtual endpoint routing' },
    { id: 'auth', label: 'Auth & Connectors', description: 'PATs, OAuth & snippets' },
    { id: 'audit', label: 'Live Audit', description: 'Real-time request feed' },
    {
      id: 'settings',
      label: 'Settings',
      description: 'Runtime gateway settings, TTLs, DCR policy, and read-only environment posture'
    }
  ];

  const activeItem = $derived(
    navItems.find((item) => item.id === consoleStore.activeTab) ?? navItems[0]
  );

  const sseMeta = $derived.by(() => {
    switch (consoleStore.sseStatus) {
      case 'connected':
        return { label: 'Live', dot: 'bg-emerald-400', text: 'text-emerald-300', border: 'border-emerald-500/30 bg-emerald-500/10' };
      case 'connecting':
        return { label: 'Connecting', dot: 'bg-sky-400 animate-pulse', text: 'text-sky-300', border: 'border-sky-500/30 bg-sky-500/10' };
      case 'reconnecting':
        return { label: 'Reconnecting', dot: 'bg-amber-400 animate-pulse', text: 'text-amber-300', border: 'border-amber-500/30 bg-amber-500/10' };
      default:
        return { label: 'Offline', dot: 'bg-zinc-500', text: 'text-zinc-400', border: 'border-line bg-surface-elevated' };
    }
  });

  function selectTab(tab: TabId): void {
    consoleStore.setTab(tab);
    closeMobileDrawer();
  }
</script>

{#snippet navIcon(id: TabId)}
  {#if id === 'overview'}
    <LayoutDashboard class="h-4 w-4 shrink-0" />
  {:else if id === 'upstreams'}
    <Server class="h-4 w-4 shrink-0" />
  {:else if id === 'profiles'}
    <Layers class="h-4 w-4 shrink-0" />
  {:else if id === 'auth'}
    <KeyRound class="h-4 w-4 shrink-0" />
  {:else if id === 'audit'}
    <Activity class="h-4 w-4 shrink-0" />
  {:else}
    <SlidersHorizontal class="h-4 w-4 shrink-0" />
  {/if}
{/snippet}

{#snippet sidebarContent()}
  <div class="flex h-full flex-col">
    <div class="flex h-16 items-center justify-between border-b border-line px-5">
      <BrandLogo />
      <button
        type="button"
        data-drawer-close
        onclick={closeMobileDrawer}
        aria-label="Close navigation menu"
        class="rounded-lg p-1.5 text-ink-muted hover:bg-surface-elevated hover:text-ink lg:hidden"
      >
        <X class="h-5 w-5" />
      </button>
    </div>

    <nav aria-label="Primary navigation" class="flex-1 space-y-1 px-3 py-4">
      {#each navItems as item (item.id)}
        <button
          type="button"
          onclick={() => selectTab(item.id)}
          aria-current={consoleStore.activeTab === item.id ? 'page' : undefined}
          class={[
            'flex w-full cursor-pointer items-center gap-3 rounded-r-md border-l-2 px-3 py-2 text-left text-sm font-medium transition-colors',
            consoleStore.activeTab === item.id
              ? 'border-accent bg-surface-elevated text-ink'
              : 'border-transparent text-ink-muted hover:bg-surface-elevated/60 hover:text-ink'
          ]}
        >
          <span class={[consoleStore.activeTab === item.id ? 'text-accent-bright' : 'text-ink-dim']}>
            {@render navIcon(item.id)}
          </span>
          <span class="min-w-0 flex-1 truncate">{item.label}</span>
          {#if item.id === 'upstreams' && consoleStore.overview !== null}
            <span class="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted tabular-nums">
              {consoleStore.overview.upstreamsTotal}
            </span>
          {:else if item.id === 'profiles' && consoleStore.overview !== null}
            <span class="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted tabular-nums">
              {consoleStore.overview.profilesCount}
            </span>
          {:else if item.id === 'settings' && consoleStore.settingsDirtyCount > 0}
            <span
              class="h-2 w-2 shrink-0 rounded-full bg-accent-bright"
              title={`${consoleStore.settingsDirtyCount} unsaved changes`}
            ></span>
          {:else if item.id === 'settings' && consoleStore.settings?.hasPendingRestart}
            <span
              class="h-2 w-2 shrink-0 rounded-full bg-amber-400"
              title="Restart required to apply transport session limits"
            ></span>
          {/if}
        </button>
      {/each}
    </nav>

    <div class="border-t border-line p-4 space-y-3">
      <div class="flex items-center justify-between gap-2 text-xs">
        <span class="text-ink-dim">Event stream</span>
        <span
          class={['inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium', sseMeta.border, sseMeta.text]}
        >
          <span class={['h-1.5 w-1.5 rounded-full', sseMeta.dot]}></span>
          {sseMeta.label}
        </span>
      </div>

      {#if consoleStore.overview}
        <div class="flex items-center justify-between text-[11px] text-ink-dim">
          <span>Version</span>
          <span class="font-mono text-ink-muted">v{consoleStore.overview.version}</span>
        </div>
      {/if}

      <button
        type="button"
        onclick={consoleStore.logout}
        class="flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2 text-xs font-medium text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
      >
        <LogOut class="h-3.5 w-3.5" />
        Sign out
      </button>
    </div>
  </div>
{/snippet}

<div class="min-h-screen bg-canvas text-ink lg:flex">
  <aside class="hidden w-64 shrink-0 border-r border-line bg-surface lg:sticky lg:top-0 lg:block lg:h-screen">
    {@render sidebarContent()}
  </aside>

  {#if mobileMenuOpen}
    <div
      {@attach drawerLifecycle}
      role="dialog"
      aria-modal="true"
      aria-label="Navigation menu"
      tabindex="-1"
      class="fixed inset-0 z-50 flex lg:hidden"
    >
      <button
        type="button"
        aria-label="Dismiss navigation drawer"
        onclick={closeMobileDrawer}
        class="fixed inset-0 bg-black/70 backdrop-blur-xs"
      ></button>
      <aside class="relative z-10 h-full w-64 border-r border-line bg-surface shadow-2xl">
        {@render sidebarContent()}
      </aside>
    </div>
  {/if}

  <div class="flex min-w-0 flex-1 flex-col">
    <header class="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-line bg-canvas/90 px-4 backdrop-blur-sm sm:px-6 lg:px-8">
      <div class="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onclick={openMobileDrawer}
          aria-label="Open navigation menu"
          aria-expanded={mobileMenuOpen}
          class="rounded-lg border border-line bg-surface p-2 text-ink-muted hover:text-ink lg:hidden"
        >
          <Menu class="h-4 w-4" />
        </button>
        <div class="min-w-0">
          <h1 class="truncate text-base font-semibold tracking-tight text-ink">
            {activeItem.label}
          </h1>
          <p class="hidden truncate text-xs text-ink-dim sm:block">{activeItem.description}</p>
        </div>
      </div>

      <div class="flex shrink-0 items-center gap-2.5">
        <span
          class={['inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium lg:hidden', sseMeta.border, sseMeta.text]}
        >
          <span class={['h-1.5 w-1.5 rounded-full', sseMeta.dot]}></span>
          {sseMeta.label}
        </span>

        <button
          type="button"
          disabled={consoleStore.refreshingAll}
          onclick={consoleStore.refreshAllUpstreams}
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink transition-colors hover:border-accent/50 hover:text-accent-bright disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshCw class={['h-3.5 w-3.5', consoleStore.refreshingAll && 'animate-spin']} />
          <span class="hidden sm:inline">Refresh Upstreams</span>
        </button>
      </div>
    </header>

    {#if consoleStore.csrfBannerVisible}
      <div
        role="alert"
        class="flex flex-wrap items-center justify-between gap-3 border-b border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-100 sm:px-6 lg:px-8"
      >
        <div class="flex items-center gap-2.5">
          <AlertTriangle class="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            Your CSRF token is out of date or rejected (<code class="font-mono text-xs">CSRF_INVALID</code>). Refresh your session or sign in again before saving changes.
          </span>
        </div>
        <div class="flex items-center gap-2">
          <button
            type="button"
            onclick={consoleStore.reloadSession}
            class="cursor-pointer rounded-md bg-amber-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-amber-300"
          >
            Refresh session
          </button>
          <button
            type="button"
            onclick={consoleStore.logout}
            class="cursor-pointer rounded-md border border-amber-500/40 px-3 py-1.5 text-xs font-medium text-amber-100 hover:bg-amber-500/15"
          >
            Sign in again
          </button>
          <button
            type="button"
            aria-label="Dismiss CSRF warning"
            onclick={consoleStore.dismissCsrfBanner}
            class="cursor-pointer rounded p-1 text-amber-300 hover:bg-amber-500/20"
          >
            <X class="h-4 w-4" />
          </button>
        </div>
      </div>
    {/if}

    <main class="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
      {@render children()}
    </main>
  </div>
</div>
