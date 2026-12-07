import { render, screen } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/state', () => ({ page: { url: new URL('http://localhost/') } }));

import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import NavRail from './NavRail.svelte';

function signInAs(role: string) {
  session.value = { user: { id: 'u1', username: 'u', display_name: 'U', role } } as typeof session.value;
}

describe('NavRail', () => {
  beforeEach(() => clearSession());

  it('users item only for owners', () => {
    signInAs('owner');
    const { unmount } = render(NavRail);
    expect(screen.getByRole('link', { name: en['nav.users'] })).toBeVisible();
    unmount();
    signInAs('operator');
    render(NavRail);
    expect(screen.queryByRole('link', { name: en['nav.users'] })).toBeNull();
    expect(screen.getByRole('link', { name: en['nav.dashboard'] })).toBeVisible();
  });

  it('renders the core items in order for an owner', () => {
    signInAs('owner');
    render(NavRail);
    const names = screen.getAllByRole('link').map((a) => a.textContent?.replace(/\s+/g, ' ').trim());
    const labels = names.map((n) => n?.replace(/^\S+ /, ''));
    const core: string[] = [en['nav.dashboard'], en['nav.users'], en['nav.security'], en['nav.audit']];
    expect(labels.filter((l) => core.includes(l as string))).toEqual(core);
  });
});
