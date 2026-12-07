<!--
  Sign-in leaves the M0 public layout (its 400 px box and old header) and resets to the root layout:
  the page draws its own frame with the brand shell.
-->
<script lang="ts">
  import { page } from '$app/state';
  import { t } from '#lib/i18n/en.ts';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();

  const title = $derived(typeof page.data.title === 'string' ? `${page.data.title} · ${t('app.name')}` : t('app.name'));
</script>

<svelte:head>
  <title>{title}</title>
</svelte:head>

<main>{@render children()}</main>
