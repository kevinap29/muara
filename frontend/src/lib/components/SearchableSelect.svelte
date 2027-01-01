<script lang="ts">
  import type { Attachment } from 'svelte/attachments';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Search from '@lucide/svelte/icons/search';
  import X from '@lucide/svelte/icons/x';

  export interface SelectOption {
    value: string;
    label: string;
    hint?: string;
  }

  interface Props {
    id: string;
    options: ReadonlyArray<SelectOption>;
    value?: string;
    placeholder?: string;
    emptyLabel?: string;
    allowEmpty?: boolean;
    ariaLabel?: string;
    disabled?: boolean;
    onchange?: (value: string) => void;
  }

  let {
    id,
    options,
    value = $bindable(''),
    placeholder = 'Select option...',
    emptyLabel = 'All',
    allowEmpty = true,
    ariaLabel,
    disabled = false,
    onchange
  }: Props = $props();

  let open = $state(false);
  let rawQuery = $state('');
  let debouncedQuery = $state('');
  let activeIndex = $state(0);
  let debounceTimer: number | null = null;
  let triggerEl: HTMLButtonElement | null = null;

  const listboxId = $derived(`${id}-listbox`);
  const optionId = (index: number): string => `${id}-opt-${index}`;

  function scrollActiveOptionIntoView(index: number): void {
    document.getElementById(optionId(index))?.scrollIntoView({ block: 'nearest' });
  }

  const clearDebounce = (): void => {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
  };

  const triggerAttach: Attachment<HTMLButtonElement> = (node) => {
    triggerEl = node;
    return () => {
      if (triggerEl === node) {
        triggerEl = null;
      }
    };
  };

  const outsideClickAttach: Attachment<HTMLDivElement> = (node) => {
    const handlePointerDown = (event: PointerEvent) => {
      if (open && !node.contains(event.target as Node)) {
        open = false;
        clearDebounce();
      }
    };
    document.addEventListener('pointerdown', handlePointerDown);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      clearDebounce();
    };
  };

  const focusOnMount: Attachment<HTMLInputElement> = (node) => {
    node.focus();
  };

  function filterOptions(query: string): SelectOption[] {
    const base: SelectOption[] = allowEmpty ? [{ value: '', label: emptyLabel }] : [];
    const merged = [...base, ...options];
    if (!query) return merged;
    return merged.filter(
      (opt) =>
        opt.label.toLowerCase().includes(query) ||
        opt.value.toLowerCase().includes(query) ||
        (opt.hint?.toLowerCase().includes(query) ?? false)
    );
  }

  function handleSearchInput(event: Event): void {
    const next = (event.currentTarget as HTMLInputElement).value;
    rawQuery = next;
    clearDebounce();
    debounceTimer = window.setTimeout(() => {
      debouncedQuery = next.trim().toLowerCase();
      activeIndex = 0;
      debounceTimer = null;
    }, 250);
  }

  const normalizedOptions = $derived.by(() => filterOptions(debouncedQuery));
  const activeOptionId = $derived(
    open && normalizedOptions[activeIndex] ? optionId(activeIndex) : undefined
  );

  const selectedLabel = $derived.by(() => {
    if (!value) return allowEmpty ? emptyLabel : '';
    return options.find((opt) => opt.value === value)?.label ?? value;
  });

  function toggleOpen(): void {
    if (disabled) return;
    open = !open;
    clearDebounce();
    if (open) {
      rawQuery = '';
      debouncedQuery = '';
      activeIndex = 0;
    }
  }

  function selectValue(next: string): void {
    clearDebounce();
    value = next;
    open = false;
    rawQuery = '';
    debouncedQuery = '';
    onchange?.(next);
  }

  function handleKeydown(event: KeyboardEvent): void {
    if (disabled) return;

    if (!open) {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        toggleOpen();
      }
      return;
    }

    if (event.key === 'Escape') {
      event.preventDefault();
      clearDebounce();
      open = false;
      triggerEl?.focus();
      return;
    }

    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (normalizedOptions.length > 0) {
        activeIndex = (activeIndex + 1) % normalizedOptions.length;
        scrollActiveOptionIntoView(activeIndex);
      }
      return;
    }

    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (normalizedOptions.length > 0) {
        activeIndex = (activeIndex - 1 + normalizedOptions.length) % normalizedOptions.length;
        scrollActiveOptionIntoView(activeIndex);
      }
      return;
    }

    if (event.key === 'Enter') {
      event.preventDefault();
      if (debounceTimer !== null) {
        clearDebounce();
        const liveQuery = rawQuery.trim().toLowerCase();
        debouncedQuery = liveQuery;
        activeIndex = 0;
        const liveMatches = filterOptions(liveQuery);
        if (liveMatches[0]) {
          selectValue(liveMatches[0].value);
        }
        return;
      }
      const target = normalizedOptions[activeIndex];
      if (target) {
        selectValue(target.value);
      }
    }
  }
</script>

<div class="relative" {@attach outsideClickAttach}>
  <div class="relative flex items-center">
    <button
      {id}
      {@attach triggerAttach}
      type="button"
      role="combobox"
      aria-haspopup="listbox"
      aria-expanded={open}
      aria-controls={listboxId}
      aria-activedescendant={activeOptionId}
      aria-label={ariaLabel}
      {disabled}
      onclick={toggleOpen}
      onkeydown={handleKeydown}
      class={[
        'flex w-full items-center justify-between gap-2 rounded-lg border border-line bg-canvas py-2 pl-3 text-left text-sm transition-colors',
        allowEmpty && value && !disabled ? 'pr-14' : 'pr-3',
        disabled
          ? 'cursor-not-allowed opacity-50'
          : 'cursor-pointer hover:border-line-strong focus-visible:border-accent'
      ]}
    >
      <span class={['truncate', value ? 'text-ink' : 'text-ink-muted']}>
        {selectedLabel || placeholder}
      </span>
      <ChevronDown class={['h-4 w-4 shrink-0 text-ink-dim transition-transform', open && 'rotate-180']} />
    </button>

    {#if allowEmpty && value && !disabled}
      <button
        type="button"
        aria-label="Clear selection"
        onclick={() => {
          selectValue('');
          triggerEl?.focus();
        }}
        class="absolute right-8 top-1/2 -translate-y-1/2 cursor-pointer rounded p-0.5 text-ink-dim transition-colors hover:bg-surface-elevated hover:text-ink"
      >
        <X class="h-3.5 w-3.5" />
      </button>
    {/if}
  </div>

  {#if open}
    <div
      class="absolute left-0 right-0 z-40 mt-1.5 overflow-hidden rounded-lg border border-line bg-surface shadow-2xl shadow-black/60"
    >
      <div class="flex items-center gap-2 border-b border-line px-2.5 py-2">
        <Search class="h-3.5 w-3.5 shrink-0 text-ink-dim" />
        <input
          {@attach focusOnMount}
          type="text"
          value={rawQuery}
          oninput={handleSearchInput}
          onkeydown={handleKeydown}
          placeholder="Filter options..."
          aria-label="Filter options"
          aria-controls={listboxId}
          aria-activedescendant={activeOptionId}
          class="w-full rounded bg-transparent px-1 py-0.5 text-xs text-ink placeholder:text-ink-dim"
        />
      </div>
      <ul
        id={listboxId}
        role="listbox"
        class="muara-scroll max-h-52 overflow-y-auto py-1"
      >
        {#if normalizedOptions.length === 0}
          <li class="px-3 py-2.5 text-xs text-ink-dim">No matching options.</li>
        {:else}
          {#each normalizedOptions as opt, index (opt.value || '__empty__')}
            <li
              id={optionId(index)}
              role="option"
              aria-selected={value === opt.value}
              onclick={() => selectValue(opt.value)}
              onkeydown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  selectValue(opt.value);
                }
              }}
              onmouseenter={() => {
                activeIndex = index;
              }}
              class={[
                'flex cursor-pointer items-center justify-between gap-2 px-3 py-2 text-xs transition-colors',
                index === activeIndex && 'bg-surface-elevated',
                value === opt.value ? 'text-accent-bright font-medium' : 'text-ink'
              ]}
            >
              <span class="truncate">{opt.label}</span>
              {#if opt.hint}
                <span class="shrink-0 font-mono text-[11px] text-ink-dim">{opt.hint}</span>
              {/if}
            </li>
          {/each}
        {/if}
      </ul>
    </div>
  {/if}
</div>
