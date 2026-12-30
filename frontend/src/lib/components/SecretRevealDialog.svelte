<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import ShieldAlert from '@lucide/svelte/icons/shield-alert';
  import type { Attachment } from 'svelte/attachments';
  import { copyToClipboard } from '../helpers/format';
  import type { SecretRevealState } from '../types';

  interface Props {
    secret: SecretRevealState | null;
    onClose: () => void;
  }

  let { secret, onClose }: Props = $props();

  let copiedPrimary = $state(false);
  let copiedSecondary = $state(false);
  let resetPrimaryTimer: number | null = null;
  let resetSecondaryTimer: number | null = null;

  const modalLifecycle: Attachment<HTMLDialogElement> = (dialog) => {
    if (!dialog.open) {
      dialog.showModal();
    }
    return () => {
      if (resetPrimaryTimer !== null) {
        window.clearTimeout(resetPrimaryTimer);
        resetPrimaryTimer = null;
      }
      if (resetSecondaryTimer !== null) {
        window.clearTimeout(resetSecondaryTimer);
        resetSecondaryTimer = null;
      }
      copiedPrimary = false;
      copiedSecondary = false;
      if (dialog.open) {
        dialog.close();
      }
    };
  };

  function handleClose(): void {
    copiedPrimary = false;
    copiedSecondary = false;
    onClose();
  }

  function handleCancel(event: Event): void {
    event.preventDefault();
    handleClose();
  }

  function handleBackdropClick(event: MouseEvent): void {
    if (event.target === event.currentTarget) {
      handleClose();
    }
  }

  async function copyPrimary(): Promise<void> {
    if (!secret) return;
    const ok = await copyToClipboard(secret.secretValue);
    if (!ok) return;
    copiedPrimary = true;
    if (resetPrimaryTimer !== null) window.clearTimeout(resetPrimaryTimer);
    resetPrimaryTimer = window.setTimeout(() => {
      copiedPrimary = false;
      resetPrimaryTimer = null;
    }, 2000);
  }

  async function copySecondary(): Promise<void> {
    if (!secret?.secondaryValue) return;
    const ok = await copyToClipboard(secret.secondaryValue);
    if (!ok) return;
    copiedSecondary = true;
    if (resetSecondaryTimer !== null) window.clearTimeout(resetSecondaryTimer);
    resetSecondaryTimer = window.setTimeout(() => {
      copiedSecondary = false;
      resetSecondaryTimer = null;
    }, 2000);
  }
</script>

{#if secret}
  <dialog
    {@attach modalLifecycle}
    oncancel={handleCancel}
    onclick={handleBackdropClick}
    aria-labelledby="secret-reveal-title"
    class="m-auto w-full max-w-lg rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/75"
  >
    <div class="p-6">
      <div class="flex items-start gap-3">
        <div
          class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-accent-bright"
        >
          <KeyRound class="h-5 w-5" />
        </div>
        <div class="min-w-0 flex-1">
          <h2 id="secret-reveal-title" class="text-base font-semibold text-ink">
            {secret.title}
          </h2>
          <p class="mt-1 text-sm text-ink-muted">{secret.subtitle}</p>
        </div>
      </div>

      <div
        class="mt-4 flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
      >
        <ShieldAlert class="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <span>
          Copy and store this value now. Muara only persists a cryptographic hash and clears it from
          memory when you close this dialog.
        </span>
      </div>

      {#if secret.secondaryLabel && secret.secondaryValue}
        <div class="mt-4">
          <span class="block text-xs font-medium text-ink-muted">{secret.secondaryLabel}</span>
          <div class="mt-1.5 flex items-center gap-2">
            <code
              class="min-w-0 flex-1 overflow-x-auto rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-xs text-ink"
            >
              {secret.secondaryValue}
            </code>
            <button
              type="button"
              onclick={copySecondary}
              aria-label="Copy client identifier"
              class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-surface-elevated px-3 py-2 text-xs font-medium text-ink transition-colors hover:border-line-strong"
            >
              {#if copiedSecondary}
                <Check class="h-3.5 w-3.5 text-emerald-400" />
                Copied
              {:else}
                <Copy class="h-3.5 w-3.5" />
                Copy
              {/if}
            </button>
          </div>
        </div>
      {/if}

      <div class="mt-4">
        <span class="block text-xs font-medium text-ink-muted">{secret.secretLabel}</span>
        <div class="mt-1.5 flex items-center gap-2">
          <code
            class="min-w-0 flex-1 break-all rounded-lg border border-accent/30 bg-canvas px-3 py-2.5 font-mono text-xs text-accent-bright"
          >
            {secret.secretValue}
          </code>
          <button
            type="button"
            onclick={copyPrimary}
            aria-label="Copy secret value"
            class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-accent px-3 py-2.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-accent-bright"
          >
            {#if copiedPrimary}
              <Check class="h-3.5 w-3.5" />
              Copied
            {:else}
              <Copy class="h-3.5 w-3.5" />
              Copy
            {/if}
          </button>
        </div>
      </div>

      <div class="mt-6 flex justify-end">
        <button
          type="button"
          onclick={handleClose}
          class="cursor-pointer rounded-lg border border-line bg-surface-elevated px-4 py-2 text-sm font-medium text-ink transition-colors hover:border-line-strong"
        >
          Done
        </button>
      </div>
    </div>
  </dialog>
{/if}
