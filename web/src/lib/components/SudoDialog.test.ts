import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@simplewebauthn/browser', () => ({ startAuthentication: vi.fn(), startRegistration: vi.fn() }));

import { startAuthentication } from '@simplewebauthn/browser';
import { clearSession, requestSudo, session, setCsrf } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import SudoDialog from './SudoDialog.svelte';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);

describe('SudoDialog', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    setCsrf('c1');
    // jsdom has no <dialog> behaviour
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
      this.setAttribute('open', '');
    };
    HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) {
      this.removeAttribute('open');
      this.dispatchEvent(new Event('close'));
    };
  });

  it('rejects when no dialog is mounted', async () => {
    await expect(requestSudo()).rejects.toBeInstanceOf(Error);
  });

  it('confirms with a passkey and stores the new csrf token', async () => {
    const options = { publicKey: { challenge: 'x' } };
    fetchMock
      .mockResolvedValueOnce(json(200, { method: 'passkey', challenge_id: 'c', options }))
      .mockResolvedValueOnce(json(200, { csrf_token: 'c2', sudo_until: '2030-01-01T00:00:00Z' }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SudoDialog);
    const done = requestSudo();
    await fireEvent.click(await screen.findByRole('button', { name: en['sudo.passkey'] }));
    await done;
    expect(calls()).toEqual(['POST /api/auth/sudo/start', 'POST /api/auth/sudo/finish']);
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
      challenge_id: 'c',
      credential: { id: 'cred' }
    });
    expect(session.csrf).toBe('c2');
  });

  it('confirms with password and code', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { method: 'password_totp' }))
      .mockResolvedValueOnce(json(200, { csrf_token: 'c3', sudo_until: '2030-01-01T00:00:00Z' }));
    render(SudoDialog);
    const done = requestSudo();
    await fireEvent.input(await screen.findByLabelText(en['signin.password']), { target: { value: 'pw' } });
    await fireEvent.input(screen.getByLabelText(en['signin.totp.code']), { target: { value: '123456' } });
    await fireEvent.click(screen.getByRole('button', { name: en['sudo.confirm'] }));
    await done;
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({ password: 'pw', code: '123456' });
    expect(session.csrf).toBe('c3');
  });

  it('shows the 409 no-method case as an error and rejects on cancel', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: 'conflict', message: 'Add a passkey first.' }));
    render(SudoDialog);
    const done = requestSudo();
    const settled = done.catch((e: unknown) => e);
    expect(await screen.findByRole('alert')).toHaveTextContent('Add a passkey first.');
    await fireEvent.click(screen.getByRole('button', { name: en['sudo.cancel'] }));
    expect(await settled).toBeInstanceOf(Error);
  });

  it('keeps the dialog open on a wrong password and shows the mismatch copy', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { method: 'password_totp' }))
      .mockResolvedValueOnce(json(401, { error: 'unauthorized', message: 'no' }));
    render(SudoDialog);
    void requestSudo().catch(() => {});
    await fireEvent.input(await screen.findByLabelText(en['signin.password']), { target: { value: 'pw' } });
    await fireEvent.input(screen.getByLabelText(en['signin.totp.code']), { target: { value: '000000' } });
    await fireEvent.click(screen.getByRole('button', { name: en['sudo.confirm'] }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(en['error.mismatch']));
  });

  it('open twice settles the first request', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { method: 'password_totp' }))
      .mockResolvedValueOnce(json(200, { csrf_token: 'c4', sudo_until: '2030-01-01T00:00:00Z' }));
    render(SudoDialog);
    const first = requestSudo();
    const second = requestSudo();
    await fireEvent.input(await screen.findByLabelText(en['signin.password']), { target: { value: 'pw' } });
    await fireEvent.input(screen.getByLabelText(en['signin.totp.code']), { target: { value: '123456' } });
    await fireEvent.click(screen.getByRole('button', { name: en['sudo.confirm'] }));
    // Both callers are answered by the one dialog; neither is left pending.
    await Promise.all([first, second]);
    expect(calls()).toEqual(['POST /api/auth/sudo/start', 'POST /api/auth/sudo/finish']);
  });

  it('rejects a pending request when the dialog unmounts', async () => {
    fetchMock.mockReturnValue(new Promise(() => {}));
    const { unmount } = render(SudoDialog);
    const pending = requestSudo().catch((e: unknown) => e);
    unmount();
    expect(await pending).toBeInstanceOf(Error);
  });

  it('shows the plain session copy, not the mismatch copy, when start returns 401', async () => {
    fetchMock.mockResolvedValueOnce(json(401, { error: 'unauthorized', message: 'x' }));
    render(SudoDialog);
    void requestSudo().catch(() => {});
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.unauthorized']);
  });

  it('names the browser reason when the passkey prompt is rejected', async () => {
    const options = { publicKey: { challenge: 'x' } };
    fetchMock.mockResolvedValueOnce(json(200, { method: 'passkey', challenge_id: 'c', options }));
    vi.mocked(startAuthentication).mockRejectedValue(new DOMException('x', 'NotAllowedError'));
    render(SudoDialog);
    void requestSudo().catch(() => {});
    await fireEvent.click(await screen.findByRole('button', { name: en['sudo.passkey'] }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(en['access.passkey.detail.NotAllowedError']);
    expect(alert).toHaveTextContent('Error: NotAllowedError');
    expect(calls()).toEqual(['POST /api/auth/sudo/start']);
  });
});
