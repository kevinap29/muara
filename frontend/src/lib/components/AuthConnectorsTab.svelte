<script lang="ts">
  import { consoleStore } from '../state/console.svelte';
  import OAuthClientsSection from './OAuthClientsSection.svelte';
  import PatSection from './PatSection.svelte';
  import type { SelectOption } from './SearchableSelect.svelte';
  import SnippetBuilder from './SnippetBuilder.svelte';

  const profileOptions = $derived<SelectOption[]>(
    consoleStore.profiles.map((p) => ({
      value: p.slug,
      label: p.displayName,
      hint: p.endpointPath
    }))
  );
</script>

<div class="space-y-6">
  <PatSection {profileOptions} />
  <OAuthClientsSection {profileOptions} />
  <SnippetBuilder {profileOptions} />
</div>
