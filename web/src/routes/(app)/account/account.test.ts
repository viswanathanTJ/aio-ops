import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn()
}));

import { goto } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const passkey = (id: string, name: string) => ({
  id,
  name,
  created_at: '2026-12-06T00:00:00Z',
  last_used_at: null
});
const me = (passkeys: unknown[]) => ({
  id: 'u1',
  username: 'owner',
  display_name: 'Owner',
  email: null,
  role: 'owner',
  has_password: false,
  totp_enabled: false,
  passkeys,
  recovery_codes_left: 10
});
const sessions = [
  { id: 's1', created_at: '2026-12-06T00:00:00Z', current: true, ip: '127.0.0.1', last_seen_at: '2026-12-06T00:05:00Z', user_agent: 'Firefox' },
  { id: 's2', created_at: '2026-12-06T00:00:00Z', current: false, ip: '127.0.0.2', last_seen_at: '2026-12-06T00:01:00Z', user_agent: 'Chrome' }
];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);

function serve(passkeys: unknown[], extra: Record<string, () => Response> = {}) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    if (route in extra) return extra[route]();
    if (route === 'GET /api/me') return json(200, me(passkeys));
    if (route === 'GET /api/me/sessions') return json(200, sessions);
    throw new Error(`unexpected ${route}`);
  });
}

describe('my account', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    sessionStorage.clear();
    clearSession();
    session.csrf = 'csrf';
  });

  it('one passkey shows the reminder', async () => {
    serve([passkey('p1', 'Laptop')]);
    const first = render(Page);
    expect(await screen.findByText("Add a second passkey so losing one device doesn't lock you out.")).toBeVisible();
    first.unmount();

    serve([passkey('p1', 'Laptop'), passkey('p2', 'Phone')]);
    render(Page);
    expect(await screen.findByText('Phone', { selector: 'strong' })).toBeVisible();
    expect(screen.queryByText(en['passkeys.reminder'])).toBeNull();
  });

  it('removing last passkey shows the server message', async () => {
    serve([passkey('p1', 'Laptop')], {
      'DELETE /api/me/passkeys/p1': () =>
        json(409, { error: 'conflict', message: 'Add another passkey before removing this one.' })
    });
    render(Page);
    await fireEvent.click(await screen.findByRole('button', { name: /Remove/ }));
    expect(await screen.findByText('Add another passkey before removing this one.')).toBeVisible();
    // Still listed: nothing was removed, and the list was not reloaded away.
    expect(screen.getByText('Laptop', { selector: 'strong' })).toBeVisible();
  });

  it('lists sessions with this device tagged and sign-out on the others only', async () => {
    serve([passkey('p1', 'Laptop')], { 'DELETE /api/me/sessions/s2': () => new Response(null, { status: 204 }) });
    render(Page);
    const list = await screen.findByRole('list', { name: en['sessions.list'] });
    const rows = within(list).getAllByRole('listitem');
    expect(within(rows[0]).getByText(en['sessions.thisDevice'])).toBeVisible();
    expect(within(rows[0]).queryByRole('button')).toBeNull();
    await fireEvent.click(within(rows[1]).getByRole('button', { name: en['sessions.signOut'] }));
    await waitFor(() => expect(calls()).toContain('DELETE /api/me/sessions/s2'));
  });

  it('a wrong current password shows the mismatch copy and keeps the session', async () => {
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'GET /api/me') return json(200, { ...me([passkey('p1', 'Laptop')]), has_password: true });
      if (route === 'GET /api/me/sessions') return json(200, sessions);
      if (route === 'POST /api/me/password') {
        return json(401, { error: 'unauthorized', message: "That didn't match. Try again." });
      }
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['password.current']), { target: { value: 'typo' } });
    await fireEvent.input(screen.getByLabelText(en['password.new']), { target: { value: 'a brand new passphrase' } });
    await fireEvent.click(screen.getByRole('button', { name: en['password.change'] }));
    expect(await screen.findByText(en['error.mismatch'])).toBeVisible();
    expect(goto).not.toHaveBeenCalled();
    expect(session.csrf).toBe('csrf');
  });
});
