import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn(), replaceState: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(async () => ({ id: 'cred' }))
}));

import { goto, replaceState } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const codes = Array.from({ length: 10 }, (_, i) => `CODE${i}-ABCDE`);
const both = { passkey: true, password_totp: true };
const claimedWithPasskey = { username: 'ada', display_name: 'Ada', passkeys: [passkey], has_password: false, totp_enabled: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();

/** Answers the invite API with `info` for `GET /api/invite/info`; `/api/session` is signed out unless `csrf` is given. */
function serve(info: unknown, csrf?: string) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    const headers = (init?.headers ?? {}) as Record<string, string>;
    if (route === 'GET /api/session') {
      return csrf
        ? json(200, { csrf_token: csrf, user: { id: 'u0', username: 'owner', display_name: 'Owner', role: 'owner' } })
        : json(401, { error: 'unauthorized', message: 'Sign in to continue.' });
    }
    expect(headers['x-invite-token']).toBe('tok');
    if (route === 'GET /api/invite/info') return json(200, info);
    if (route === 'POST /api/invite/claim') return json(201, {});
    if (route === 'POST /api/invite/passkey/start') return json(200, { challenge_id: 'c1', options: { publicKey: {} } });
    if (route === 'POST /api/invite/passkey/finish') return json(200, passkey);
    if (route === 'POST /api/invite/finish') {
      return json(200, {
        signed_in: { csrf_token: 'fresh', recovery_codes_left: 10, user: { id: 'u1', username: 'ada', display_name: 'Ada', role: 'operator' } },
        recovery_codes: codes
      });
    }
    return new Response(null, { status: 404 });
  });
}

const info = (extra: Record<string, unknown> = {}) => ({
  role: 'operator',
  email: 'ada@ops.example.com',
  expires_at: '2026-12-08T00:00:00Z',
  methods: both,
  claimed: null,
  ...extra
});

describe('invite page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    sessionStorage.clear();
    sessionStorage.setItem('aio.inviteToken', 'tok');
  });

  it('404 shows not found', async () => {
    fetchMock.mockImplementation(async (url) =>
      String(url) === '/api/session' ? json(401, { error: 'unauthorized', message: '' }) : json(404, { error: 'not_found', message: 'nope' })
    );
    render(Page);
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
    // The stale token is dropped, so a reload does not ask again.
    expect(sessionStorage.getItem('aio.inviteToken')).toBeNull();
  });

  it('410 shows the expired copy', async () => {
    fetchMock.mockImplementation(async (url) =>
      String(url) === '/api/session' ? json(401, { error: 'unauthorized', message: '' }) : json(410, { error: 'expired', message: 'gone' })
    );
    render(Page);
    expect(await screen.findByText(en['error.expired'])).toBeVisible();
    expect(sessionStorage.getItem('aio.inviteToken')).toBeNull();
  });

  it('a load failure that is not the link shows a heading and keeps the token', async () => {
    fetchMock.mockImplementation(async (url) =>
      String(url) === '/api/session' ? json(401, { error: 'unauthorized', message: '' }) : json(500, { error: 'internal', message: '' })
    );
    render(Page);
    expect(await screen.findByRole('heading', { name: en['invite.accept.failed.title'] })).toBeVisible();
    expect(screen.getByRole('alert')).toHaveTextContent(en['invite.accept.error.load']);
    expect(sessionStorage.getItem('aio.inviteToken')).toBe('tok');
  });

  it('moves the link token out of the URL and into the header', async () => {
    sessionStorage.clear();
    history.replaceState(null, '', '/invite?token=fromlink');
    fetchMock.mockImplementation(async (url, init) => {
      // The URL is cleaned before the first request goes out.
      expect(replaceState).toHaveBeenCalledWith('/invite', {});
      if (String(url) === '/api/session') return json(401, { error: 'unauthorized', message: '' });
      expect(String(url)).not.toContain('fromlink');
      expect((init?.headers as Record<string, string>)['x-invite-token']).toBe('fromlink');
      return json(200, info());
    });
    render(Page);
    expect(await screen.findByLabelText(en['invite.accept.username'])).toBeVisible();
    expect(sessionStorage.getItem('aio.inviteToken')).toBe('fromlink');
    expect(replaceState).toHaveBeenCalledWith('/invite', {});
    history.replaceState(null, '', '/');
  });

  it('prefills the email and claims with the CSRF token when a session is live', async () => {
    serve(info(), 'csrf-live');
    render(Page);
    expect(await screen.findByLabelText(en['invite.accept.email'])).toHaveValue('ada@ops.example.com');
    await fireEvent.input(screen.getByLabelText(en['invite.accept.username']), { target: { value: 'ada' } });
    await fireEvent.input(screen.getByLabelText(en['invite.accept.name']), { target: { value: 'Ada' } });
    await fireEvent.click(screen.getByRole('button', { name: en['invite.accept.continue'] }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(true));
    const [, init] = fetchMock.mock.calls.find(([, i]) => i?.method === 'POST')!;
    const headers = init?.headers as Record<string, string>;
    expect(headers['x-csrf-token']).toBe('csrf-live');
    expect(headers['x-invite-token']).toBe('tok');
    expect(JSON.parse(init?.body as string)).toEqual({ username: 'ada', display_name: 'Ada', email: 'ada@ops.example.com' });
  });

  it('only enabled methods are offered', async () => {
    serve(info({ claimed: claimedWithPasskey, methods: { passkey: true, password_totp: false } }));
    render(Page);
    expect(await screen.findByRole('button', { name: en['invite.accept.passkey'] })).toBeVisible();
    expect(screen.queryByRole('button', { name: en['invite.accept.password'] })).toBeNull();
  });

  it('reload after claim resumes at method step', async () => {
    serve(info({ claimed: { ...claimedWithPasskey, passkeys: [] } }));
    render(Page);
    expect(await screen.findByRole('heading', { name: en['invite.accept.method.title'] })).toBeVisible();
    expect(screen.queryByLabelText(en['invite.accept.username'])).toBeNull();
    // No credential yet: nothing to finish with.
    expect(screen.getByRole('button', { name: en['invite.accept.finish'] })).toBeDisabled();
  });

  it('finish shows recovery codes then signs in', async () => {
    serve(info({ claimed: claimedWithPasskey }));
    render(Page);
    await fireEvent.click(await screen.findByRole('button', { name: en['invite.accept.finish'] }));
    for (const code of codes) expect(await screen.findByText(code)).toBeVisible();

    // While the codes are on screen, leaving the page asks for confirmation.
    const leave = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(leave);
    expect(leave.defaultPrevented).toBe(true);

    await fireEvent.click(screen.getByLabelText(en['recovery.saved']));
    await fireEvent.click(screen.getByRole('button', { name: en['recovery.continue'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(session.csrf).toBe('fresh');
    expect(sessionStorage.getItem('aio.inviteToken')).toBeNull();
  });
});
