<script lang="ts">
  import type { components } from '#lib/api/client.ts';
  import { formatDateTime } from '#lib/format.ts';
  import { t } from '#lib/i18n/en.ts';
  import { tick } from 'svelte';
  import Icon from './Icon.svelte';
  import TypedConfirm from './TypedConfirm.svelte';

  type UserView = components['schemas']['UserView'];
  type RoleName = components['schemas']['RoleName'];

  let {
    user,
    busy,
    onrole,
    ondisabled,
    onsignout,
    onremove,
    onsessions
  }: {
    user: UserView;
    busy: boolean;
    onrole: (role: RoleName) => Promise<boolean>;
    ondisabled: (disabled: boolean) => void;
    onsignout: () => void;
    onremove: () => void;
    onsessions: () => void;
  } = $props();

  const roles: RoleName[] = ['owner', 'operator', 'viewer'];
  const pending = $derived(user.status === 'pending');
  const disabled = $derived(user.status === 'disabled');

  let menuOpen = $state(false);
  let menuButton = $state<HTMLButtonElement>();
  let menu = $state<HTMLElement>();
  /** Where the menu sits, from its button: it is drawn in the top layer, outside the table's scroll box. */
  let menuPos = $state({ top: 0, right: 0 });
  const menuId = $props.id();
  let removeDialog = $state<HTMLDialogElement>();
  let removing = $state(false);

  const initials = $derived(
    (user.display_name.trim() || user.username)
      .split(/\s+/)
      .slice(0, 2)
      .map((w) => w.charAt(0))
      .join('')
      .toUpperCase()
  );
  const methods = $derived.by(() => {
    const passkey = user.passkey_count > 0;
    const password = user.has_password && user.totp_enabled;
    if (passkey && password) return t('users.methods.both');
    if (passkey) return t('users.methods.passkey');
    if (password) return t('users.methods.password');
    return t('users.methods.none');
  });

  async function changeRole(event: Event & { currentTarget: HTMLSelectElement }) {
    const select = event.currentTarget;
    const ok = await onrole(select.value as RoleName);
    // A refusal puts the select back to what the server has.
    if (!ok) select.value = user.role;
  }

  async function toggleMenu() {
    if (menuOpen) return closeMenu();
    const box = menuButton?.getBoundingClientRect();
    if (box) menuPos = { top: box.bottom, right: document.documentElement.clientWidth - box.right };
    menuOpen = true;
    await tick();
    // `popover="manual"` puts the menu above the table's overflow clipping; jsdom has no popovers.
    menu?.showPopover?.();
    // Near the bottom edge, open upwards instead of running off the screen.
    const anchor = menuButton?.getBoundingClientRect();
    const height = menu?.offsetHeight ?? 0;
    if (anchor && anchor.bottom + height > document.documentElement.clientHeight) {
      menuPos = { ...menuPos, top: Math.max(8, anchor.top - height) };
    }
  }
  function closeMenu(refocus = false) {
    if (menuOpen) menu?.hidePopover?.();
    menuOpen = false;
    if (refocus) void tick().then(() => menuButton?.focus());
  }
  function pick(action: () => void) {
    closeMenu(true);
    action();
  }
  function onMenuKey(event: KeyboardEvent) {
    if (event.key === 'Escape' && menuOpen) {
      event.stopPropagation();
      closeMenu(true);
    }
  }
  function onWindowClick(event: MouseEvent) {
    if (menuOpen && !(event.target as Element | null)?.closest('.menu-wrap')) closeMenu();
  }
  /** Scrolls this soon after opening are the browser bringing the button into view, not the user. */
  const SCROLL_GRACE_MS = 100;
  let openedAt = 0;
  /** The menu is placed from a measurement, so any scroll or resize would leave it adrift. */
  function onWindowMove() {
    if (menuOpen && performance.now() - openedAt >= SCROLL_GRACE_MS) closeMenu();
  }
  $effect(() => {
    if (!menuOpen) return;
    openedAt = performance.now();
    // `scroll` does not bubble: listen in the capture phase to also hear the table's own scroll box.
    window.addEventListener('scroll', onWindowMove, true);
    return () => window.removeEventListener('scroll', onWindowMove, true);
  });
  function onFocusOut(event: FocusEvent) {
    const next = event.relatedTarget as Node | null;
    if (menuOpen && next && !(event.currentTarget as HTMLElement).contains(next)) closeMenu();
  }
  function openRemove() {
    removing = true;
    removeDialog?.showModal();
  }
  function confirmRemove() {
    removeDialog?.close();
    onremove();
  }
</script>

<svelte:window onclick={onWindowClick} onresize={onWindowMove} />

<tr class:muted-row={disabled}>
  <td>
    <div class="who">
      <span class="avatar" aria-hidden="true">{initials}</span>
      <span class="names">
        <strong>{user.display_name}</strong>
        <span class="muted mono">{user.username}</span>
      </span>
    </div>
  </td>
  <td>{user.email || ''}</td>
  <td>
    <select
      aria-label={t('users.role.label', { name: user.display_name })}
      value={user.role}
      disabled={pending || busy}
      onchange={changeRole}
    >
      {#each roles as r (r)}
        <option value={r} selected={user.role === r}>{t(`users.role.${r}`)}</option>
      {/each}
    </select>
  </td>
  <td>{methods}</td>
  <td>{user.last_active_at ? formatDateTime(user.last_active_at) : t('users.lastActive.never')}</td>
  <td>
    {#if user.live_sessions > 0}
      <button type="button" class="link" aria-label={t('users.sessions.view', { name: user.display_name, n: user.live_sessions })} onclick={onsessions}>
        {user.live_sessions}
      </button>
    {:else}
      {user.live_sessions}
    {/if}
  </td>
  <td>
    {#if user.you}
      <span class="tag">{t('users.status.you')}</span>
    {:else if pending}
      <span class="tag">{t('users.status.pending')}</span>
    {:else if disabled}
      <span class="tag">{t('users.status.disabled')}</span>
    {/if}
  </td>
  <td class="actions-cell">
    <div class="menu-wrap" onkeydown={onMenuKey} onfocusout={onFocusOut} role="presentation">
      <button
        type="button"
        class="icon-btn"
        bind:this={menuButton}
        aria-label={t('users.menu.open', { name: user.display_name })}
        aria-expanded={menuOpen}
        aria-controls={menuOpen ? menuId : undefined}
        onclick={() => void toggleMenu()}
      >
        <Icon name="more_vert" />
      </button>
      {#if menuOpen}
        <!-- A disclosure of plain buttons (Tab moves through them), not an ARIA menu. -->
        <div
          class="menu"
          id={menuId}
          role="group"
          aria-label={t('users.menu.open', { name: user.display_name })}
          popover="manual"
          data-cssom-style
          bind:this={menu}
          style:top="{menuPos.top}px"
          style:right="{menuPos.right}px"
        >
          {#if !user.you}
            <button type="button" disabled={busy} onclick={() => pick(onsignout)}>
              <Icon name="logout" />{t('users.action.signOut')}
            </button>
            {#if !pending}
              {#if disabled}
                <button type="button" disabled={busy} onclick={() => pick(() => ondisabled(false))}>
                  <Icon name="check_circle" />{t('users.action.enable')}
                </button>
              {:else}
                <button type="button" disabled={busy} onclick={() => pick(() => ondisabled(true))}>
                  <Icon name="block" />{t('users.action.disable')}
                </button>
              {/if}
            {/if}
            <button type="button" disabled={busy} onclick={() => pick(openRemove)}>
              <Icon name="delete" />{t('users.action.remove')}
            </button>
          {/if}
        </div>
      {/if}
    </div>
    {#if !user.you}
      <dialog class="modal" bind:this={removeDialog} aria-labelledby="remove-{user.id}" onclose={() => (removing = false)}>
        <h2 id="remove-{user.id}">{t('users.remove.title', { name: user.display_name })}</h2>
        <p class="muted">{t('users.remove.body')}</p>
        {#if removing}
          <TypedConfirm expected={user.username} label={t('users.remove.label', { username: user.username })} onconfirm={confirmRemove} />
        {/if}
        <div class="actions">
          <button type="button" class="btn text" onclick={() => removeDialog?.close()}>{t('users.remove.cancel')}</button>
        </div>
      </dialog>
    {/if}
  </td>
</tr>

<style>
  td {
    padding: 12px 16px;
    border-bottom: 1px solid var(--outline-variant);
    vertical-align: middle;
    text-align: left;
  }
  .muted-row {
    color: var(--on-surface-variant);
  }
  .who {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .avatar {
    width: 36px;
    height: 36px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    flex: none;
    background: var(--primary-container);
    color: var(--on-primary-container);
    font-size: var(--fs-label);
    font-weight: 500;
  }
  .names {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  select {
    height: 40px;
    padding: 0 8px;
    border-radius: var(--r-s);
    border: 1px solid var(--outline);
    background: transparent;
    color: var(--on-surface);
    font: inherit;
  }
  select:disabled {
    opacity: 0.6;
  }
  .link {
    background: none;
    border: 0;
    padding: 4px 8px;
    color: var(--primary);
    font: inherit;
    cursor: pointer;
    text-decoration: underline;
  }
  /* The button sits at the cell's end without right-aligning the cell, so dialogs opened from it keep start-aligned text. */
  .menu-wrap {
    position: relative;
    display: block;
    width: max-content;
    margin-inline-start: auto;
  }
  .menu {
    /* In the top layer (popover): placed from the button's measurements by `style:top/right`. */
    position: fixed;
    inset: auto;
    margin: 0;
    border: 0;
    min-width: 200px;
    padding: 8px 0;
    display: flex;
    flex-direction: column;
    border-radius: var(--r-m);
    background: var(--surface-c-high);
    box-shadow: var(--shadow);
    text-align: left;
  }
  .menu button {
    display: flex;
    align-items: center;
    gap: 12px;
    height: 44px;
    padding: 0 16px;
    border: 0;
    background: none;
    color: var(--on-surface);
    font: inherit;
    cursor: pointer;
  }
  .menu button:hover {
    background: var(--surface-c-highest);
  }
  .menu button:disabled {
    opacity: 0.6;
    cursor: default;
  }
  dialog {
    text-align: left;
  }
</style>
