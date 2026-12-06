<script lang="ts">
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { session } from '#lib/auth/session.svelte.ts';
  import { t, type MessageKey } from '#lib/i18n/en.ts';
  import Icon from './Icon.svelte';

  // Items for later modules are added here when their routes exist; none are shown disabled.
  type Item = { href: '/(app)' | '/(app)/users' | '/(app)/security' | '/(app)/audit'; label: MessageKey; icon: string; ownerOnly?: boolean };
  const all: Item[] = [
    { href: '/(app)', label: 'nav.dashboard', icon: 'dashboard' },
    { href: '/(app)/users', label: 'nav.users', icon: 'group', ownerOnly: true },
    { href: '/(app)/security', label: 'nav.security', icon: 'shield_lock', ownerOnly: true },
    { href: '/(app)/audit', label: 'nav.audit', icon: 'receipt_long' }
  ];
  const items = $derived(all.filter((i) => !i.ownerOnly || session.value?.user.role === 'owner'));

  const isActive = (href: Item['href']) => {
    const path = resolve(href);
    return path === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(path);
  };
</script>

<nav class="rail" aria-label={t('nav.label')}>
  <div class="logo" aria-hidden="true"><Icon name="deployed_code" fill /></div>
  {#each items as item (item.href)}
    <a href={resolve(item.href)} class:active={isActive(item.href)} aria-current={isActive(item.href) ? 'page' : undefined}>
      <span class="pill"><Icon name={item.icon} /></span>
      <span>{t(item.label)}</span>
    </a>
  {/each}
</nav>

<style>
  .rail {
    background: var(--surface-c-low);
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 12px 0;
    gap: 4px;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow: auto;
  }
  .logo {
    width: 48px;
    height: 48px;
    border-radius: 16px;
    background: var(--primary-container);
    color: var(--on-primary-container);
    display: grid;
    place-items: center;
    margin-bottom: 16px;
  }
  a {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
    color: var(--on-surface-variant);
    font-size: 11.5px;
    font-weight: 500;
    width: 80px;
    padding: 4px 0;
    border-radius: var(--r-m);
  }
  .pill {
    width: 56px;
    height: 32px;
    border-radius: 16px;
    display: grid;
    place-items: center;
    transition: background 0.15s;
  }
  a:hover .pill {
    background: var(--surface-c-highest);
  }
  a.active {
    color: var(--on-surface);
  }
  a.active .pill {
    background: var(--secondary-container);
    color: var(--on-secondary-container);
  }
  a.active :global(.ms) {
    font-variation-settings:
      'FILL' 1,
      'wght' 400;
  }
  @media (max-width: 760px) {
    .rail {
      position: fixed;
      bottom: 0;
      top: auto;
      height: 72px;
      width: 100%;
      flex-direction: row;
      justify-content: space-around;
      padding: 0;
      z-index: 10;
    }
    .logo {
      display: none;
    }
    a {
      width: auto;
    }
  }
</style>
