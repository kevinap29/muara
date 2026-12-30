<script lang="ts">
  interface Props {
    compact?: boolean;
    size?: 'sm' | 'md' | 'lg';
  }

  let { compact = false, size = 'md' }: Props = $props();

  const iconSizeClass = $derived(
    size === 'sm' ? 'h-6 w-6' : size === 'lg' ? 'h-9 w-9' : 'h-7 w-7'
  );
  const textSizeClass = $derived(
    size === 'sm' ? 'text-sm' : size === 'lg' ? 'text-xl' : 'text-base'
  );
</script>

<span class="inline-flex items-center gap-2.5 select-none">
  <svg
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    class={iconSizeClass}
    aria-hidden="true"
  >
    <rect width="32" height="32" rx="8" fill="#18181B" stroke="#27272A" stroke-width="1.5" />
    <path
      d="M6.5 23.5C6.5 14.8 9.2 9.2 12 9.2C14.1 9.2 15.3 13.6 16 17.5"
      stroke="#38BDF8"
      stroke-width="2.6"
      stroke-linecap="round"
    />
    <path
      d="M25.5 23.5C25.5 14.8 22.8 9.2 20 9.2C17.9 9.2 16.7 13.6 16 17.5"
      stroke="#0EA5E9"
      stroke-width="2.6"
      stroke-linecap="round"
    />
    <path
      d="M11 23.5C12.7 19.6 14.3 17.5 16 17.5C17.7 17.5 19.3 19.6 21 23.5"
      stroke="#F4F4F5"
      stroke-width="2.2"
      stroke-linecap="round"
    />
  </svg>
  {#if !compact}
    <span class={`font-semibold tracking-tight text-ink ${textSizeClass}`}>Muara</span>
  {/if}
</span>
