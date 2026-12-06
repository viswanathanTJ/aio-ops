<script lang="ts">
  import { page } from '$app/state';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();

  const title = $derived(typeof page.data.title === 'string' ? `${page.data.title} · ${t('app.name')}` : t('app.name'));
</script>

<svelte:head>
  <title>{title}</title>
</svelte:head>

<div class="public">
  <main class="box">
    <div class="brand">
      <Icon name="deployed_code" fill />
      <b>{t('app.name')}</b>
    </div>
    {@render children()}
  </main>
</div>

<style>
  .public {
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
  }
  .box {
    width: min(400px, 100%);
    display: flex;
    flex-direction: column;
    gap: 24px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 20px;
    color: var(--primary);
  }
  .brand b {
    color: var(--on-surface);
    font-weight: 500;
  }
</style>
