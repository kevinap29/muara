<script lang="ts">
  import AlertCircle from '@lucide/svelte/icons/alert-circle';
  import CheckCircle2 from '@lucide/svelte/icons/check-circle-2';
  import Info from '@lucide/svelte/icons/info';
  import X from '@lucide/svelte/icons/x';
  import AppShell from './lib/components/AppShell.svelte';
  import AuthConnectorsTab from './lib/components/AuthConnectorsTab.svelte';
  import BrandLogo from './lib/components/BrandLogo.svelte';
  import LiveAuditTab from './lib/components/LiveAuditTab.svelte';
  import LoginView from './lib/components/LoginView.svelte';
  import OverviewTab from './lib/components/OverviewTab.svelte';
  import ProfilesTab from './lib/components/ProfilesTab.svelte';
  import SecretRevealDialog from './lib/components/SecretRevealDialog.svelte';
  import SettingsTab from './lib/components/SettingsTab.svelte';
  import UpstreamsTab from './lib/components/UpstreamsTab.svelte';
  import { consoleStore } from './lib/state/console.svelte';
  import type { ToastItem } from './lib/types';

  $effect(() => {
    void consoleStore.bootstrap();
    return () => {
      consoleStore.dispose();
    };
  });

  function reportBoundaryError(err: unknown): void {
    console.error(err);
    const label = err instanceof Error ? err.message : 'Unexpected UI error';
    consoleStore.pushToast('error', `Panel error caught: ${label}`);
  }

  function toastClasses(tone: ToastItem['tone']): string {
    switch (tone) {
      case 'success':
        return 'border-emerald-500/40 bg-emerald-950/90 text-emerald-100';
      case 'warning':
        return 'border-amber-500/40 bg-amber-950/90 text-amber-100';
      case 'error':
        return 'border-rose-500/40 bg-rose-950/90 text-rose-100';
      default:
        return 'border-sky-500/40 bg-zinc-900/95 text-zinc-100';
    }
  }
</script>

{#snippet tabError(error: unknown, reset: () => void)}
  <div
    role="alert"
    class="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-center text-sm text-rose-100"
  >
    <p class="font-semibold">This panel encountered a rendering error.</p>
    <p class="mt-1 text-xs text-rose-200/80">
      {error instanceof Error ? error.message : 'Please retry or switch to another tab.'}
    </p>
    <button
      type="button"
      onclick={reset}
      class="mt-4 cursor-pointer rounded-lg border border-rose-400/40 bg-rose-500/20 px-4 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
    >
      Retry panel
    </button>
  </div>
{/snippet}

{#if consoleStore.authState === 'checking'}
  <main class="muara-ambient-glow flex min-h-screen flex-col items-center justify-center gap-4 bg-canvas px-4">
    <BrandLogo size="lg" />
    <p class="text-xs text-ink-dim">Checking operator session...</p>
  </main>
{:else if consoleStore.authState === 'unauthenticated'}
  <LoginView />
{:else}
  <AppShell>
    {#if consoleStore.activeTab === 'overview'}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <OverviewTab />
      </svelte:boundary>
    {:else if consoleStore.activeTab === 'upstreams'}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <UpstreamsTab />
      </svelte:boundary>
    {:else if consoleStore.activeTab === 'profiles'}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <ProfilesTab />
      </svelte:boundary>
    {:else if consoleStore.activeTab === 'auth'}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <AuthConnectorsTab />
      </svelte:boundary>
    {:else if consoleStore.activeTab === 'audit'}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <LiveAuditTab />
      </svelte:boundary>
    {:else}
      <svelte:boundary failed={tabError} onerror={reportBoundaryError}>
        <SettingsTab />
      </svelte:boundary>
    {/if}
  </AppShell>

  <SecretRevealDialog secret={consoleStore.secretReveal} onClose={consoleStore.clearSecretReveal} />
{/if}

{#if consoleStore.toasts.length > 0}
  <div
    aria-live="polite"
    class="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
  >
    {#each consoleStore.toasts as toast (toast.id)}
      <div
        class={[
          'pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-xs shadow-xl shadow-black/50 backdrop-blur-sm',
          toastClasses(toast.tone)
        ]}
      >
        {#if toast.tone === 'success'}
          <CheckCircle2 class="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
        {:else if toast.tone === 'error' || toast.tone === 'warning'}
          <AlertCircle
            class={[
              'mt-0.5 h-4 w-4 shrink-0',
              toast.tone === 'error' ? 'text-rose-400' : 'text-amber-400'
            ]}
          />
        {:else}
          <Info class="mt-0.5 h-4 w-4 shrink-0 text-accent-bright" />
        {/if}
        <p class="min-w-0 flex-1 leading-relaxed">{toast.message}</p>
        <button
          type="button"
          aria-label="Dismiss notification"
          onclick={() => consoleStore.dismissToast(toast.id)}
          class="cursor-pointer rounded p-0.5 opacity-70 hover:opacity-100"
        >
          <X class="h-3.5 w-3.5" />
        </button>
      </div>
    {/each}
  </div>
{/if}
