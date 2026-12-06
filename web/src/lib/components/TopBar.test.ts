import { fireEvent, render, screen } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import TopBar from './TopBar.svelte';

describe('TopBar profile menu', () => {
  beforeEach(() => {
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
    clearSession();
    session.value = { user: { id: 'u1', username: 'ada', display_name: 'Ada', role: 'owner' } } as typeof session.value;
  });

  it('menu returns focus to the trigger on Escape', async () => {
    render(TopBar, { title: 'Dashboard', agentStatus: null });
    const trigger = screen.getByRole('button', { name: en['topbar.profile'] });
    await fireEvent.click(trigger);
    // Opening moves focus into the menu.
    const first = await screen.findByRole('link', { name: en['topbar.myAccount'] });
    await vi.waitFor(() => expect(first).toHaveFocus());
    expect(trigger).toHaveAttribute('aria-expanded', 'true');

    await fireEvent.keyDown(first, { key: 'Escape' });
    expect(screen.queryByRole('link', { name: en['topbar.myAccount'] })).toBeNull();
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(trigger).toHaveFocus();
  });
});
