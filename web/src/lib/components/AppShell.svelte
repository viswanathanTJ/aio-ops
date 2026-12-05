<script lang="ts">
  import type { AgentStatus } from '#lib/api/client.ts';
  import type { Snippet } from 'svelte';
  import NavRail from './NavRail.svelte';
  import TopBar from './TopBar.svelte';

  let {
    title,
    agentStatus = null,
    children
  }: { title: string; agentStatus?: AgentStatus | null; children: Snippet } = $props();
</script>

<div class="app">
  <NavRail />
  <div class="main">
    <TopBar {title} {agentStatus} />
    <main class="content">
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
  @media (max-width: 760px) {
    .app {
      grid-template-columns: 1fr;
    }
    .content {
      padding-bottom: 96px;
    }
  }
</style>
