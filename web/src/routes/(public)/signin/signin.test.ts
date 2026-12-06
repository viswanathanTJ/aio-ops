import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn()
}));

import { goto } from '$app/navigation';
import { startAuthentication } from '@simplewebauthn/browser';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const user = { id: 'u1', username: 'owner', display_name: 'Owner', role: 'owner' };
const signedIn = { csrf_token: 'csrf-9', recovery_codes_left: 7, user };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();
// The page asks /api/session once on mount; the sign-in flows below start after that.
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`).slice(1);
const bodyOf = (i: number) => JSON.parse(String(fetchMock.mock.calls[i + 1][1]?.body));
const signedOut = () => json(401, { error: 'unauthorized', message: 'Sign in.' });

async function submitPassword() {
  await fireEvent.click(screen.getByRole('button', { name: en['signin.password.link'] }));
  await fireEvent.input(screen.getByLabelText(en['signin.username']), { target: { value: 'owner' } });
  await fireEvent.input(screen.getByLabelText(en['signin.password']), { target: { value: 'hunter2' } });
  await fireEvent.click(screen.getByRole('button', { name: en['signin.continue'] }));
}

describe('sign-in page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    sessionStorage.clear();
    clearSession();
    fetchMock.mockResolvedValueOnce(signedOut());
  });

  it('loads the session on mount and goes home when already signed in', async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json(200, { csrf_token: 'csrf-live', user }));
    render(Page);
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(session.csrf).toBe('csrf-live');
    expect(fetchMock.mock.calls.map(([url]) => String(url))).toEqual(['/api/session']);
  });

  it('stays on the page when signed out', async () => {
    render(Page);
    await waitFor(() => expect(session.loaded).toBe(true));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(goto).not.toHaveBeenCalled();
  });

  it('password then totp calls endpoints in order and navigates home', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp', 'recovery'] }))
      .mockResolvedValueOnce(json(200, signedIn));
    render(Page);
    await submitPassword();
    await fireEvent.input(await screen.findByLabelText(en['signin.totp.code']), { target: { value: '123456' } });
    await fireEvent.click(screen.getByRole('button', { name: en['signin.verify'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(calls()).toEqual(['POST /api/auth/password', 'POST /api/auth/totp']);
    expect(bodyOf(0)).toEqual({ username: 'owner', password: 'hunter2' });
    expect(bodyOf(1)).toEqual({ ticket: 'tk', code: '123456' });
    expect(session.csrf).toBe('csrf-9');
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBeNull();
  });

  it('second step offers a recovery code and remembers how many are left', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp', 'recovery'] }))
      .mockResolvedValueOnce(json(200, signedIn));
    render(Page);
    await submitPassword();
    await fireEvent.click(await screen.findByRole('button', { name: en['signin.recovery.link'] }));
    await fireEvent.input(screen.getByLabelText(en['signin.recovery.code']), { target: { value: 'ABCDE-12345' } });
    await fireEvent.click(screen.getByRole('button', { name: en['signin.verify'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(calls()[1]).toBe('POST /api/auth/recovery');
    expect(bodyOf(1)).toEqual({ ticket: 'tk', code: 'ABCDE-12345' });
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBe('7');
  });

  it('always offers the recovery code on the first screen and signs in by username', async () => {
    fetchMock.mockResolvedValueOnce(json(200, signedIn));
    render(Page);
    await fireEvent.click(screen.getByRole('button', { name: en['signin.recovery.link'] }));
    await fireEvent.input(screen.getByLabelText(en['signin.username']), { target: { value: 'owner' } });
    await fireEvent.input(screen.getByLabelText(en['signin.recovery.code']), { target: { value: 'ABCDE12345' } });
    await fireEvent.click(screen.getByRole('button', { name: en['signin.verify'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(bodyOf(0)).toEqual({ username: 'owner', code: 'ABCDE12345' });
  });

  it('shows the mismatch copy on 401', async () => {
    fetchMock.mockResolvedValueOnce(json(401, { error: 'unauthorized', message: 'nope' }));
    render(Page);
    await submitPassword();
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.mismatch']);
    expect(goto).not.toHaveBeenCalled();
  });

  it('shows the lockout copy on 429 locked', async () => {
    fetchMock.mockResolvedValueOnce(json(429, { error: 'locked', message: 'Locked.' }));
    render(Page);
    await submitPassword();
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.locked']);
  });

  it('passkey button calls start, usePasskey, finish', async () => {
    const options = { publicKey: { challenge: 'abc', rpId: 'ops.example.com' } };
    const credential = { id: 'cred', response: {} };
    fetchMock
      .mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options }))
      .mockResolvedValueOnce(json(200, signedIn));
    vi.mocked(startAuthentication).mockResolvedValue(credential as never);
    render(Page);
    await fireEvent.click(screen.getByRole('button', { name: en['signin.passkey'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(startAuthentication).toHaveBeenCalledWith({ optionsJSON: options.publicKey });
    expect(calls()).toEqual(['POST /api/auth/passkey/start', 'POST /api/auth/passkey/finish']);
    expect(bodyOf(1)).toEqual({ challenge_id: 'ch1', credential });
  });

  it('shows a passkey error when the browser ceremony fails', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options: { publicKey: {} } }));
    vi.mocked(startAuthentication).mockRejectedValue(new Error('NotAllowedError'));
    render(Page);
    await fireEvent.click(screen.getByRole('button', { name: en['signin.passkey'] }));
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.passkeyFailed']);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('shows the forbidden copy when passkey sign-in is turned off', async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: 'forbidden', message: 'Passkey sign-in is turned off.' }));
    render(Page);
    await fireEvent.click(screen.getByRole('button', { name: en['signin.passkey'] }));
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.forbidden']);
  });

  it('shows the network copy when a password submit cannot reach the server', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(Page);
    await submitPassword();
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.network']);
  });

  it('moves focus to the new step heading', async () => {
    render(Page);
    await fireEvent.click(screen.getByRole('button', { name: en['signin.password.link'] }));
    await waitFor(() => expect(screen.getByRole('heading', { name: en['signin.title'] })).toHaveFocus());
  });
});
