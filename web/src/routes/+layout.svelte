<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import '#lib/styles/fonts.css';
  import '#lib/styles/m3.css';
  import '#lib/styles/brand.css';
  import '#lib/styles/motion.css';
  import { Toaster } from '#lib/brand/index.ts';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<svelte:head>
  <title>{t('app.name')}</title>
</svelte:head>

{@render children()}
<Toaster />
