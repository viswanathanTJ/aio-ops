<script lang="ts">
  import type { AgentStatus } from '#lib/api/client.ts';
  import { t } from '#lib/i18n/en.ts';
  import { initTheme, setTheme, type Theme } from '#lib/theme.ts';
  import { onMount } from 'svelte';
  import Icon from './Icon.svelte';

  let { title, agentStatus }: { title: string; agentStatus: AgentStatus | null } = $props();

  let theme = $state<Theme>('dark');
  onMount(() => {
    theme = initTheme();
  });
  function toggle() {
    theme = theme === 'dark' ? 'light' : 'dark';
    setTheme(theme);
  }
</script>

<header class="topbar">
  <h1>{title}</h1>
  <span class="grow"></span>
  {#if agentStatus}
    <span class="tag agent" data-status={agentStatus}>
      <span class="dot" class:warn={agentStatus === 'mismatch'} class:err={agentStatus === 'down'}></span>
      {t(`topbar.agent.${agentStatus}`)}
    </span>
  {/if}
  <button
    type="button"
    class="icon-btn"
    onclick={toggle}
    aria-label={theme === 'dark' ? t('theme.toggle.toLight') : t('theme.toggle.toDark')}
  >
    {#if theme === 'dark'}
      <Icon name="light_mode" />
    {:else}
      <Icon name="dark_mode" />
    {/if}
  </button>
</header>

<style>
  .topbar {
    height: 64px;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 0 24px;
    position: sticky;
    top: 0;
    background: var(--surface);
    z-index: 5;
  }
  h1 {
    font-size: var(--fs-headline);
    font-weight: 400;
    margin: 0;
  }
  .grow {
    flex: 1;
  }
</style>
