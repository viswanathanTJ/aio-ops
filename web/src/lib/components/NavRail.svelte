<script lang="ts">
  import { afterNavigate } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { session } from '#lib/auth/session.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import { navItems, type NavItem } from '#lib/nav/index.ts';
  import { tick } from 'svelte';
  import { MediaQuery } from 'svelte/reactivity';
  import Icon from './Icon.svelte';
  import { drawer, swipeToClose } from './drawer.svelte.ts';

  const items = $derived(navItems.filter((i) => !i.ownerOnly || session.value?.user.role === 'owner'));

  const isActive = (href: NavItem['href']) => {
    const path = resolve(href);
    return path === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(path);
  };

  // Drawer breakpoint (R9). Without matchMedia (jsdom, server) this behaves as desktop.
  const drawerQuery =
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? new MediaQuery('(max-width: 900px)')
      : null;
  const isDrawer = $derived(drawerQuery?.current ?? false);

  let hamburger = $state<HTMLButtonElement>();
  let panel = $state<HTMLElement>();
  let navEl = $state<HTMLElement>();

  async function toggle() {
    drawer.toggle();
    if (drawer.open) {
      await tick();
      panel?.querySelector<HTMLElement>('a[href]')?.focus();
    }
  }

  function close(restoreFocus: boolean) {
    if (!drawer.open) return;
    drawer.hide();
    if (restoreFocus) hamburger?.focus();
  }

  // Focus leaving the open drawer (Tab past the last link, Shift+Tab before the hamburger) closes it,
  // so focus never lands behind the scrim or panel (WCAG 2.2 SC 2.4.11). A null relatedTarget
  // (window blur, a click on the non-focusable scrim) is ignored: switching apps must not close it,
  // and the scrim click closes it itself.
  function focusout(event: FocusEvent) {
    const next = event.relatedTarget;
    if (drawer.open && next instanceof Node && !navEl?.contains(next)) drawer.hide();
  }

  function keydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && drawer.open) close(true);
  }

  function pageshow(event: PageTransitionEvent) {
    if (event.persisted) drawer.hide();
  }

  afterNavigate(() => drawer.hide());

  // `inert` only on phones while closed (R9). Set as an attribute: Svelte would assign the `inert`
  // property, which jsdom does not reflect.
  $effect(() => {
    panel?.toggleAttribute('inert', isDrawer && !drawer.open);
  });

  // Back to desktop width: the drawer resets to closed.
  $effect(() => {
    if (!isDrawer) drawer.hide();
  });
</script>

<svelte:window onkeydown={keydown} onpageshow={pageshow} />

<nav class="rail" class:open={drawer.open} aria-label={t('nav.label')} bind:this={navEl} onfocusout={focusout}>
  <button
    type="button"
    class="hamburger"
    bind:this={hamburger}
    aria-controls="nav"
    aria-expanded={drawer.open}
    aria-label={t('access.shell.menu')}
    onclick={toggle}
  >
    {#if drawer.open}<Icon name="close" />{:else}<Icon name="menu" />{/if}
  </button>
  <!-- Pointer-only affordance: Esc and the links close the drawer for keyboard users. -->
  <div class="scrim" aria-hidden="true" onclick={() => close(true)}></div>
  <div id="nav" class="panel" bind:this={panel} use:swipeToClose={() => close(true)}>
    <div class="logo" aria-hidden="true"><Icon name="deployed_code" fill /></div>
    {#each items as item (item.href)}
      <a
        href={resolve(item.href)}
        class:active={isActive(item.href)}
        aria-current={isActive(item.href) ? 'page' : undefined}
        onclick={() => drawer.hide()}
      >
        <span class="pill"><Icon name={item.icon} /></span>
        <span>{t(item.label)}</span>
      </a>
    {/each}
  </div>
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
  /* Desktop: the panel adds no box, so the logo and links stay the rail's flex items. */
  .panel {
    display: contents;
  }
  .hamburger,
  .scrim {
    display: none;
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

  /* <= 900px: off-canvas drawer. The <nav> box is the hamburger's 48x48 slot in the top bar row, so
     the landmark stays visible; the scrim and panel are fixed to the viewport (no transform on .rail). */
  @media (max-width: 900px) {
    .rail {
      position: fixed;
      top: calc(env(safe-area-inset-top) + 8px);
      left: max(8px, env(safe-area-inset-left));
      width: 48px;
      height: 48px;
      padding: 0;
      gap: 0;
      background: none;
      overflow: visible;
      z-index: 20;
    }
    .hamburger {
      display: grid;
      place-items: center;
      width: 48px;
      height: 48px;
      padding: 0;
      border: 0;
      border-radius: 999px;
      background: none;
      color: var(--on-surface);
      cursor: pointer;
    }
    .hamburger:hover {
      background: var(--surface-c-highest);
    }
    /* Open: the hamburger (now a close button) sits above the scrim and panel, so it is never
       focusable while covered (WCAG 2.2 SC 2.4.11). */
    .rail.open .hamburger {
      position: relative;
      z-index: 3;
    }
    .scrim {
      display: block;
      position: fixed;
      inset: 0;
      height: 100dvh;
      z-index: 1;
      background: rgb(0 0 0 / 0.45);
      opacity: 0;
      pointer-events: none;
      transition: opacity var(--dur-2) var(--ease-out);
    }
    .rail.open .scrim {
      opacity: 1;
      pointer-events: auto;
    }
    .panel {
      display: flex;
      flex-direction: column;
      align-items: stretch;
      gap: 4px;
      position: fixed;
      top: 0;
      left: 0;
      z-index: 2;
      width: min(320px, 86vw);
      height: 100dvh;
      box-sizing: border-box;
      padding: calc(env(safe-area-inset-top) + 12px) 12px calc(env(safe-area-inset-bottom) + 12px)
        calc(env(safe-area-inset-left) + 12px);
      background: var(--surface-c-low);
      border-radius: 0 var(--r-xl) var(--r-xl) 0;
      overflow-y: auto;
      overscroll-behavior: contain;
      touch-action: pan-y;
      transform: translateX(-100%);
      visibility: hidden;
      transition:
        transform var(--dur-3) var(--ease-emph-in),
        visibility 0s linear var(--dur-3);
    }
    .rail.open .panel {
      transform: none;
      visibility: visible;
      box-shadow: var(--shadow);
      transition: transform var(--dur-3) var(--ease-emph);
    }
    /* The open drawer's close button sits at the panel's top-left (8px + 48px), so the logo
       starts to its right on the same row instead of underneath it. */
    .logo {
      margin: 0 0 12px 52px;
    }
    a {
      flex-direction: row;
      gap: 12px;
      width: 100%;
      min-height: 48px;
      padding: 0 16px 0 4px;
      font-size: 14px;
      border-radius: 999px;
    }
    .pill {
      width: 40px;
      height: 32px;
      flex: none;
    }
    a:hover {
      background: var(--surface-c-highest);
    }
    a.active {
      background: var(--secondary-container);
      color: var(--on-secondary-container);
    }
    a:hover .pill,
    a.active .pill {
      background: none;
    }
  }
</style>
