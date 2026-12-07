<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import '#lib/styles/fonts.css';
  import '#lib/styles/m3.css';
  import '#lib/styles/brand.css';
  import '#lib/styles/motion.css';
  import Toaster from '#lib/brand/Toaster.svelte';
  import { installKeyboardOffset } from '#lib/brand/keyboard.ts';
  import { onMount } from 'svelte';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();

  onMount(() => installKeyboardOffset());
</script>

<svelte:head>
  <title>{t('app.name')}</title>
</svelte:head>

{@render children()}
<Toaster />
