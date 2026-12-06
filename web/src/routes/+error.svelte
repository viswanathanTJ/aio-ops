<script lang="ts">
  import { page } from '$app/state';
  import Banner from '#lib/components/Banner.svelte';
  import AppShell from '#lib/components/AppShell.svelte';
  import { health } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';

  const notFound = $derived(page.status === 404);
</script>

<!-- Outside the (app) group, so unknown URLs still show the shell instead of a bare page. -->
<AppShell title={notFound ? t('error.notFound.title') : t('app.name')} agentStatus={health.value?.agent ?? null}>
  <Banner kind="error" message={notFound ? t('error.notFound.body') : t('error.internal')} />
</AppShell>
