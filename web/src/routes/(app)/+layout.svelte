<script lang="ts">
  import { page } from '$app/state';
  import AppShell from '#lib/components/AppShell.svelte';
  import SudoDialog from '#lib/components/SudoDialog.svelte';
  import { health, loadHealth } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';

  let { children }: { children: Snippet } = $props();

  const title = $derived(typeof page.data.title === 'string' ? page.data.title : t('app.name'));

  onMount(() => {
    const timer = setInterval(loadHealth, 15_000);
    return () => clearInterval(timer);
  });
</script>

<AppShell {title} agentStatus={health.value?.agent ?? null}>
  {@render children()}
</AppShell>
<SudoDialog />
