<script lang="ts">
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import type { Attachment } from 'svelte/attachments';

  interface Props {
    open: boolean;
    title: string;
    description: string;
    confirmLabel?: string;
    cancelLabel?: string;
    tone?: 'danger' | 'primary';
    busy?: boolean;
    onConfirm: () => void | Promise<void>;
    onCancel: () => void;
  }

  let {
    open,
    title,
    description,
    confirmLabel = 'Confirm',
    cancelLabel = 'Cancel',
    tone = 'danger',
    busy = false,
    onConfirm,
    onCancel
  }: Props = $props();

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

  function handleBackdropClick(event: MouseEvent): void {
    if (busy) return;
    if (event.target === event.currentTarget) {
      onCancel();
    }
  }

  function handleCancel(event: Event): void {
    event.preventDefault();
    if (!busy) {
      onCancel();
    }
  }
</script>

{#if open}
  <dialog
    {@attach modalLifecycle}
    oncancel={handleCancel}
    onclick={handleBackdropClick}
    aria-labelledby="confirm-dialog-title"
    class="m-auto w-full max-w-md rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl shadow-black/70"
  >
    <div class="p-6">
      <div class="flex items-start gap-3.5">
        <div
          class={[
            'flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border',
            tone === 'danger'
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-400'
              : 'border-accent/30 bg-accent/10 text-accent-bright'
          ]}
        >
          <AlertTriangle class="h-5 w-5" />
        </div>
        <div class="min-w-0 flex-1">
          <h2 id="confirm-dialog-title" class="text-base font-semibold text-ink">
            {title}
          </h2>
          <p class="mt-1.5 text-sm leading-relaxed text-ink-muted">
            {description}
          </p>
        </div>
      </div>

      <div class="mt-6 flex items-center justify-end gap-2.5">
        <button
          type="button"
          disabled={busy}
          onclick={onCancel}
          class="cursor-pointer rounded-lg border border-line bg-transparent px-4 py-2 text-sm font-medium text-ink-muted transition-colors hover:border-line-strong hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          disabled={busy}
          onclick={onConfirm}
          class={[
            'cursor-pointer rounded-lg px-4 py-2 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50',
            tone === 'danger'
              ? 'bg-rose-600 text-white hover:bg-rose-500'
              : 'bg-accent text-zinc-950 hover:bg-accent-bright'
          ]}
        >
          {busy ? 'Working...' : confirmLabel}
        </button>
      </div>
    </div>
  </dialog>
{/if}
