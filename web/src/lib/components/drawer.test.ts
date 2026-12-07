import { fireEvent, render, screen } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/state', () => ({ page: { url: new URL('http://localhost/') } }));
vi.mock('$app/navigation', () => ({ afterNavigate: vi.fn(), goto: vi.fn() }));

import { afterNavigate } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import NavRail from './NavRail.svelte';
import { drawer } from './drawer.svelte.ts';

/** Stub matchMedia: `phone` decides whether the ≤ 900px drawer query matches. */
function stubViewport(phone: boolean) {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: phone && query.includes('900px'),
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn()
  }));
}

function setup() {
  render(NavRail);
  const nav = screen.getByRole('navigation', { name: en['nav.label'] });
  const hamburger = screen.getByRole('button', { name: en['access.shell.menu'] });
  const panel = nav.querySelector<HTMLElement>('#nav')!;
  return { nav, hamburger, panel };
}

/** A plain bubbling event carrying touch coordinates (jsdom's Touch support is partial). */
function touch(node: Element, type: 'touchstart' | 'touchend', x: number, y: number) {
  const ev = new Event(type, { bubbles: true });
  const point = [{ clientX: x, clientY: y }];
  Object.assign(ev, { touches: type === 'touchstart' ? point : [], changedTouches: point });
  node.dispatchEvent(ev);
}

describe('mobile navigation drawer', () => {
  beforeEach(() => {
    drawer.hide();
    clearSession();
    session.value = { user: { id: 'u1', username: 'u', display_name: 'U', role: 'owner' } } as typeof session.value;
    stubViewport(true);
  });
  afterEach(() => {
    drawer.hide();
    vi.unstubAllGlobals();
  });

  it('hamburger_toggles_aria_expanded', async () => {
    const { hamburger, nav } = setup();
    expect(hamburger).toHaveAttribute('aria-controls', 'nav');
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(hamburger);
    expect(hamburger).toHaveAttribute('aria-expanded', 'true');
    expect(nav).toHaveClass('open');
    // Opening moves focus to the first link.
    const first = screen.getAllByRole('link')[0];
    await vi.waitFor(() => expect(first).toHaveFocus());
    await fireEvent.click(hamburger);
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
    expect(nav).not.toHaveClass('open');
  });

  it('open_hamburger_shows_close_icon_and_keeps_its_name', async () => {
    const { hamburger } = setup();
    expect(hamburger.querySelector('.ms')).toHaveTextContent('menu');
    await fireEvent.click(hamburger);
    expect(hamburger).toHaveAttribute('aria-expanded', 'true');
    expect(hamburger).toHaveAccessibleName(en['access.shell.menu']);
    expect(hamburger.querySelector('.ms')).toHaveTextContent('close');
    await fireEvent.click(hamburger);
    expect(hamburger.querySelector('.ms')).toHaveTextContent('menu');
  });

  it('closed_drawer_is_inert_and_hidden', async () => {
    const { hamburger, nav, panel } = setup();
    expect(panel).toHaveAttribute('inert');
    expect(nav).not.toHaveClass('open');
    await fireEvent.click(hamburger);
    expect(panel).not.toHaveAttribute('inert');
    expect(nav).toHaveClass('open');
  });

  it('escape_closes_and_returns_focus_to_hamburger', async () => {
    const { hamburger, nav } = setup();
    await fireEvent.click(hamburger);
    const first = screen.getAllByRole('link')[0];
    await vi.waitFor(() => expect(first).toHaveFocus());
    await fireEvent.keyDown(first, { key: 'Escape' });
    expect(nav).not.toHaveClass('open');
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
    expect(hamburger).toHaveFocus();
  });

  it('scrim_click_closes', async () => {
    const { hamburger, nav } = setup();
    await fireEvent.click(hamburger);
    const scrim = nav.querySelector('.scrim')!;
    expect(scrim).not.toBeNull();
    await fireEvent.click(scrim);
    expect(nav).not.toHaveClass('open');
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
    expect(hamburger).toHaveFocus();
  });

  it('nav_link_click_closes_drawer', async () => {
    const { hamburger, nav } = setup();
    await fireEvent.click(hamburger);
    const link = screen.getByRole('link', { name: en['nav.dashboard'] });
    link.addEventListener('click', (e) => e.preventDefault()); // jsdom cannot navigate
    await fireEvent.click(link);
    expect(nav).not.toHaveClass('open');
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
  });

  it('desktop_has_no_inert', async () => {
    stubViewport(false);
    const { panel } = setup();
    expect(panel).not.toHaveAttribute('inert');
    expect(screen.getByRole('link', { name: en['nav.dashboard'] })).toBeVisible();
  });

  it('swipe_left_over_60_closes', async () => {
    const { hamburger, nav, panel } = setup();
    await fireEvent.click(hamburger);
    // A short swipe (40px) keeps it open.
    touch(panel, 'touchstart', 200, 100);
    touch(panel, 'touchend', 160, 104);
    await tick();
    expect(nav).toHaveClass('open');
    // A mostly vertical drag keeps it open.
    touch(panel, 'touchstart', 200, 100);
    touch(panel, 'touchend', 120, 260);
    await tick();
    expect(nav).toHaveClass('open');
    // More than 60px to the left, mostly horizontal: closes.
    touch(panel, 'touchstart', 200, 100);
    touch(panel, 'touchend', 110, 110);
    await tick();
    expect(nav).not.toHaveClass('open');
    expect(hamburger).toHaveFocus();
  });

  it('focus_leaving_drawer_closes_it', async () => {
    const outside = document.createElement('button');
    outside.textContent = 'outside';
    document.body.appendChild(outside);
    try {
      const { hamburger, nav } = setup();
      await fireEvent.click(hamburger);
      const links = screen.getAllByRole('link');
      await vi.waitFor(() => expect(links[0]).toHaveFocus());
      // Moving inside the nav keeps it open.
      links[1].focus();
      await tick();
      expect(nav).toHaveClass('open');
      // Moving to a control outside the nav closes it.
      outside.focus();
      await tick();
      expect(nav).not.toHaveClass('open');
      expect(hamburger).toHaveAttribute('aria-expanded', 'false');
      expect(outside).toHaveFocus();
    } finally {
      outside.remove();
    }
  });

  it('after_navigate_closes_drawer', async () => {
    const { hamburger, nav } = setup();
    const callback = vi.mocked(afterNavigate).mock.calls.at(-1)?.[0];
    expect(callback).toBeTypeOf('function');
    await fireEvent.click(hamburger);
    expect(nav).toHaveClass('open');
    callback!({} as Parameters<NonNullable<typeof callback>>[0]);
    await tick();
    expect(nav).not.toHaveClass('open');
  });

  it('bfcache_pageshow_starts_closed', async () => {
    const { hamburger, nav } = setup();
    await fireEvent.click(hamburger);
    // A normal pageshow leaves it alone; a bfcache restore closes it.
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: false }));
    await tick();
    expect(nav).toHaveClass('open');
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }));
    await tick();
    expect(nav).not.toHaveClass('open');
  });
});
