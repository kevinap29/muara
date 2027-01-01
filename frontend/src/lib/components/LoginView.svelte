<script lang="ts">
  import AlertCircle from '@lucide/svelte/icons/alert-circle';
  import Eye from '@lucide/svelte/icons/eye';
  import EyeOff from '@lucide/svelte/icons/eye-off';
  import LockKeyhole from '@lucide/svelte/icons/lock-keyhole';
  import { consoleStore } from '../state/console.svelte';
  import BrandLogo from './BrandLogo.svelte';

  let passphrase = $state('');
  let showPassphrase = $state(false);

  const isDisabled = $derived(
    consoleStore.loginBusy || consoleStore.loginRetryAfterSec > 0 || passphrase.length === 0
  );

  async function handleSubmit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (isDisabled) return;
    const submitted = passphrase;
    const ok = await consoleStore.login(submitted);
    if (ok) {
      passphrase = '';
      showPassphrase = false;
    }
  }
</script>

<main class="muara-ambient-glow flex min-h-screen items-center justify-center bg-canvas px-4 py-12">
  <div class="w-full max-w-md rounded-2xl border border-line bg-surface p-8 shadow-2xl shadow-black/60">
    <div class="mb-6 flex flex-col items-start gap-4">
      <div class="flex w-full items-center justify-between gap-3">
        <BrandLogo size="lg" />
        <span class="rounded-md border border-line bg-canvas px-2 py-0.5 font-mono text-[11px] text-ink-muted">
          muara serve
        </span>
      </div>
      <div>
        <h1 class="text-xl font-semibold tracking-tight text-ink">Operator Console</h1>
        <p class="mt-1 text-sm text-ink-muted">
          Where all your MCP servers meet. One OAuth 2.1 door, zero IdP.
        </p>
        <p class="mt-2 text-xs text-ink-dim">
          Localhost-only administration port. Enter the owner passphrase to unlock gateway controls.
        </p>
      </div>
    </div>

    {#if consoleStore.loginError}
      <div
        role="alert"
        class="mb-5 flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-3 text-sm text-rose-200"
      >
        <AlertCircle class="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
        <div class="min-w-0 flex-1">
          <p>{consoleStore.loginError}</p>
          {#if consoleStore.loginRetryAfterSec > 0}
            <p class="mt-1 font-mono text-xs text-rose-300 tabular-nums">
              Retry available in {consoleStore.loginRetryAfterSec}s
            </p>
          {/if}
        </div>
      </div>
    {/if}

    <form onsubmit={handleSubmit} class="space-y-4">
      <div>
        <label for="owner-passphrase" class="block text-xs font-medium text-ink-muted">
          Owner passphrase
        </label>
        <div class="relative mt-1.5">
          <input
            id="owner-passphrase"
            type={showPassphrase ? 'text' : 'password'}
            bind:value={passphrase}
            autocomplete="current-password"
            placeholder="Enter passphrase"
            required
            class="w-full rounded-lg border border-line bg-canvas py-2.5 pl-3.5 pr-11 text-sm text-ink placeholder:text-ink-dim focus:border-accent"
          />
          <button
            type="button"
            onclick={() => {
              showPassphrase = !showPassphrase;
            }}
            aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
            class="absolute inset-y-0 right-0 flex w-10 cursor-pointer items-center justify-center text-ink-dim hover:text-ink"
          >
            {#if showPassphrase}
              <EyeOff class="h-4 w-4" />
            {:else}
              <Eye class="h-4 w-4" />
            {/if}
          </button>
        </div>
      </div>

      <button
        type="submit"
        disabled={isDisabled}
        class="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-accent px-4 py-2.5 text-sm font-semibold text-zinc-950 transition-colors hover:bg-accent-bright disabled:cursor-not-allowed disabled:opacity-50"
      >
        <LockKeyhole class="h-4 w-4" />
        {#if consoleStore.loginBusy}
          Signing in...
        {:else if consoleStore.loginRetryAfterSec > 0}
          Locked ({consoleStore.loginRetryAfterSec}s)
        {:else}
          Sign in
        {/if}
      </button>
    </form>

    <div class="mt-6 border-t border-line pt-4 text-xs text-ink-dim">
      Protected by HttpOnly SameSite=Strict session cookie and CSRF header verification.
    </div>
  </div>
</main>
