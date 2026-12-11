import { fireEvent, render, screen } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@simplewebauthn/browser', () => ({ startAuthentication: vi.fn(), startRegistration: vi.fn() }));

import { startRegistration } from '@simplewebauthn/browser';
import { clearSession, setCsrf } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import PasskeyList from './PasskeyList.svelte';

const fetchMock = vi.fn<typeof fetch>();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

describe('PasskeyList add', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    setCsrf('c1');
  });

  it('names the browser reason with the register copy', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { challenge_id: 'c', options: { publicKey: { challenge: 'x' } } }));
    vi.mocked(startRegistration).mockRejectedValue(new DOMException('x', 'InvalidStateError'));
    render(PasskeyList, { passkeys: [], onchange: () => {} });
    await fireEvent.click(screen.getByRole('button', { name: new RegExp(en['passkeys.add']) }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(en['access.passkey.detail.InvalidStateError.register']);
    expect(alert).toHaveTextContent('Error: InvalidStateError');
  });

  it('keeps server failures as plain error text', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: 'conflict', message: 'Too many passkeys.' }));
    render(PasskeyList, { passkeys: [], onchange: () => {} });
    await fireEvent.click(screen.getByRole('button', { name: new RegExp(en['passkeys.add']) }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many passkeys.');
    expect(startRegistration).not.toHaveBeenCalled();
  });

  it('shows the network copy when the server cannot be reached', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(PasskeyList, { passkeys: [], onchange: () => {} });
    await fireEvent.click(screen.getByRole('button', { name: new RegExp(en['passkeys.add']) }));
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.network']);
  });
});
