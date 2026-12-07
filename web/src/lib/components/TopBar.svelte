<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api } from '#lib/api/client.ts';
  import { clearSession, session } from '#lib/auth/session.svelte.ts';
  import type { AgentStatus } from '#lib/api/client.ts';
  import { t } from '#lib/i18n/en.ts';
  import { initTheme, setTheme, type Theme } from '#lib/theme.ts';
  import { onMount, tick } from 'svelte';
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

  let menuOpen = $state(false);
  let menu = $state<HTMLElement>();
  let trigger = $state<HTMLButtonElement>();
  const listId = $props.id();

  async function toggleMenu() {
    menuOpen = !menuOpen;
    if (menuOpen) {
      await tick();
      menu?.querySelector<HTMLElement>('li a, li button')?.focus();
    }
  }

  function escape(event: KeyboardEvent) {
    if (event.key === 'Escape' && menuOpen) {
      menuOpen = false;
      trigger?.focus();
    }
  }

  async function signOut() {
    menuOpen = false;
    try {
      await api('POST', '/api/auth/logout');
    } catch {
      // Already signed out, or the server is away: either way this tab leaves the app.
    }
    clearSession();
    await goto(resolve('/(public)/signin'));
  }

  function outside(event: MouseEvent) {
    if (menuOpen && menu && !menu.contains(event.target as Node)) menuOpen = false;
  }
</script>

<svelte:window onclick={outside} onkeydown={escape} />

<header class="topbar">
  <h1>{title}</h1>
  <span class="grow"></span>
  {#if agentStatus}
    <span class="tag agent" data-status={agentStatus}>
      <span class="dot" class:warn={agentStatus === 'mismatch'} class:err={agentStatus === 'down'}></span>
      <span class="label">{t(`topbar.agent.${agentStatus}`)}</span>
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
  <div class="profile" bind:this={menu}>
    <button
      type="button"
      class="icon-btn"
      bind:this={trigger}
      aria-label={t('topbar.profile')}
      aria-expanded={menuOpen}
      aria-controls={listId}
      onclick={toggleMenu}
    >
      <Icon name="account_circle" />
    </button>
    {#if menuOpen}
      <div class="menu">
        <p class="who">{session.value?.user.display_name ?? ''}</p>
        <ul id={listId}>
          <li>
            <a href={resolve('/(app)/account')} onclick={() => (menuOpen = false)}>{t('topbar.myAccount')}</a>
          </li>
          <li><button type="button" onclick={signOut}>{t('topbar.signOut')}</button></li>
        </ul>
      </div>
    {/if}
  </div>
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
  .profile {
    position: relative;
  }
  .menu {
    position: absolute;
    right: 0;
    top: 44px;
    min-width: 200px;
    display: flex;
    flex-direction: column;
    padding: 8px 0;
    border-radius: var(--r-m);
    background: var(--surface-c-high);
    box-shadow: var(--shadow);
  }
  .menu .who {
    margin: 0;
    padding: 8px 16px;
    font-size: var(--fs-label);
    color: var(--on-surface-variant);
  }
  .menu ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .menu a,
  .menu button {
    display: block;
    width: 100%;
    padding: 12px 16px;
    text-align: left;
    background: none;
    border: 0;
    color: var(--on-surface);
    font: inherit;
    cursor: pointer;
  }
  .menu a:hover,
  .menu button:hover {
    background: var(--surface-c-highest);
  }
  @media (max-width: 760px) {
    .topbar {
      height: calc(64px + env(safe-area-inset-top));
      padding-top: env(safe-area-inset-top);
      padding-left: max(16px, env(safe-area-inset-left));
      padding-right: max(16px, env(safe-area-inset-right));
    }
  }
  /* <= 900px: the title clears NavRail's fixed 48px hamburger (8px inset + 48px + 8px gap), and the
     row gets the safe-area top inset at the same breakpoint as the hamburger's top offset.
     After the <= 760px block so it wins there too. */
  @media (max-width: 900px) {
    .topbar {
      height: calc(64px + env(safe-area-inset-top));
      padding-top: env(safe-area-inset-top);
      padding-left: calc(max(8px, env(safe-area-inset-left)) + 56px);
    }
  }
  /* <= 420px: the agent tag keeps its dot; the text stays for screen readers only (R7). */
  @media (max-width: 420px) {
    .agent .label {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0 0 0 0);
      clip-path: inset(50%);
      white-space: nowrap;
      border: 0;
    }
  }
</style>
