<script lang="ts">
  import AppShell from '#lib/components/AppShell.svelte';
  import { health, loadHealth } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import '#lib/styles/fonts.css';
  import '#lib/styles/m3.css';
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';

  let { children }: { children: Snippet } = $props();

  onMount(() => {
    const timer = setInterval(loadHealth, 15_000);
    return () => clearInterval(timer);
  });
</script>

<svelte:head>
  <title>{t('app.name')}</title>
</svelte:head>

<AppShell title={t('dashboard.title')} agentStatus={health.value?.agent ?? null}>
  {@render children()}
</AppShell>
