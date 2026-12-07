<script lang="ts">
  import type { AgentStatus } from '#lib/api/client.ts';
  import { session } from '#lib/auth/session.svelte.ts';
  import { banners, dismissRecoveryBanner, loadRecoveryBanner, refreshAllowlistBanner } from '#lib/banners.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';
  import { autoStackTables } from '#lib/brand/actions.ts';
  import Banner from './Banner.svelte';
  import NavRail from './NavRail.svelte';
  import TopBar from './TopBar.svelte';

  let {
    title,
    agentStatus = null,
    children
  }: { title: string; agentStatus?: AgentStatus | null; children: Snippet } = $props();

  const isOwner = $derived(session.value?.user.role === 'owner');

  onMount(() => {
    loadRecoveryBanner();
    if (isOwner) void refreshAllowlistBanner();
  });
</script>

<div class="app">
  <NavRail />
  <div class="main">
    <TopBar {title} {agentStatus} />
    <main class="content" use:autoStackTables>
      {#if isOwner && banners.allowlistEmpty}
        <Banner
          kind="warning"
          message={t('banner.noAllowlist')}
          link={{ href: '/(app)/security', label: t('banner.noAllowlist.link') }}
        />
      {/if}
      {#if banners.recoveryLeft !== null}
        <Banner
          kind="info"
          message={banners.recoveryLeft === 1
            ? t('banner.recoveryLeft.one')
            : t('banner.recoveryLeft', { n: banners.recoveryLeft })}
          ondismiss={dismissRecoveryBanner}
        />
      {/if}
      {@render children()}
    </main>
  </div>
</div>

<style>
  .app {
    display: grid;
    grid-template-columns: 88px 1fr;
    min-height: 100vh;
  }
  .main {
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .content {
    padding: 8px 24px 48px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .content > :global(*) {
    min-width: 0;
  }
  @media (max-width: 760px) {
    .app {
      grid-template-columns: 1fr;
    }
    .content {
      padding-left: max(16px, env(safe-area-inset-left));
      padding-right: max(16px, env(safe-area-inset-right));
      padding-bottom: 96px;
      max-width: 100%;
    }
    .content > :global(*) {
      max-width: 100%;
    }
  }
</style>
