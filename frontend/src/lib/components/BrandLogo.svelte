<script lang="ts">
  interface Props {
    compact?: boolean;
    size?: 'sm' | 'md' | 'lg';
  }

  let { compact = false, size = 'md' }: Props = $props();
  const uid = $props.id();
  const gradAId = $derived(`${uid}-grad-a`);
  const gradBId = $derived(`${uid}-grad-b`);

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
    class={['shrink-0', iconSizeClass]}
    aria-hidden="true"
  >
    <defs>
      <linearGradient id={gradAId} x1="3" y1="6" x2="29" y2="26" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#38BDF8" />
        <stop offset="50%" stop-color="#0EA5E9" />
        <stop offset="100%" stop-color="#0284C7" />
      </linearGradient>
      <linearGradient id={gradBId} x1="7" y1="26" x2="25" y2="8" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#0284C7" />
        <stop offset="55%" stop-color="#0EA5E9" />
        <stop offset="100%" stop-color="#38BDF8" />
      </linearGradient>
    </defs>
    <path
      d="M4.5 25.5L4.5 11C4.5 8 8.2 6.8 10.3 9L16 15.2L21.7 9C23.8 6.8 27.5 8 27.5 11L27.5 25.5"
      stroke={`url(#${gradAId})`}
      stroke-width="3.6"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
    <path
      d="M9.2 25.5L9.2 15L16 22L22.8 15L22.8 25.5"
      stroke={`url(#${gradBId})`}
      stroke-width="2.6"
      stroke-linecap="round"
      stroke-linejoin="round"
      opacity="0.92"
    />
    <path
      d="M13 25.5L16 21.8L19 25.5"
      stroke="#E0F2FE"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
  </svg>
  {#if !compact}
    <span class={`font-semibold tracking-tight text-ink ${textSizeClass}`}>Muara</span>
  {/if}
</span>
