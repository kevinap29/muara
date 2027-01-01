import type { Attachment } from 'svelte/attachments';

export const modalLifecycle: Attachment<HTMLDialogElement> = (dialog) => {
  if (!dialog.open) {
    dialog.showModal();
  }
  return () => {
    if (dialog.open) {
      dialog.close();
    }
  };
};
