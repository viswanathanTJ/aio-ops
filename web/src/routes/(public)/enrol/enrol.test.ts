import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn(), replaceState: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(async () => ({ id: 'cred' }))
}));

import { replaceState } from '$app/navigation';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const codes = Array.from({ length: 10 }, (_, i) => `CODE${i}-ABCDE`);

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();

/** The `x-enrol-token` header of every call so far (asserted in the tests, never inside the mock). */
const tokens = () => fetchMock.mock.calls.map(([, init]) => (init?.headers as Record<string, string>)['x-enrol-token']);

/** Answers the enrolment API; `passkeys` is what the server reports as registered so far. */
function serve(passkeys: unknown[]) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    if (route === 'GET /api/enrol/info') return json(200, { username: 'owner', passkeys });
    if (route === 'POST /api/enrol/passkey/start') return json(200, { challenge_id: 'c1', options: { publicKey: {} } });
    if (route === 'POST /api/enrol/passkey/finish') return json(200, { passkeys: [passkey] });
    if (route === 'POST /api/enrol/finish') return json(200, { codes });
    return new Response(null, { status: 404 });
  });
}

describe('enrol page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    sessionStorage.clear();
    sessionStorage.setItem('aio.enrolToken', 'tok');
  });

  it('finish disabled until a passkey is registered', async () => {
    serve([]);
    render(Page);
    expect(await screen.findByRole('heading', { name: 'Register a new passkey for owner' })).toBeVisible();
    const finish = screen.getByRole('button', { name: en['enrol.finish'] });
    expect(finish).toBeDisabled();

    await fireEvent.click(screen.getByRole('button', { name: en['enrol.create'] }));
    await waitFor(() => expect(finish).toBeEnabled());
    expect(new Set(tokens())).toEqual(new Set(['tok']));
  });

  it('shows the new recovery codes, then a link to sign in', async () => {
    serve([passkey]);
    render(Page);
    await fireEvent.click(await screen.findByRole('button', { name: en['enrol.finish'] }));
    for (const code of codes) expect(await screen.findByText(code)).toBeVisible();
    await fireEvent.click(screen.getByLabelText(en['recovery.saved']));
    await fireEvent.click(screen.getByRole('button', { name: en['recovery.continue'] }));
    expect(await screen.findByRole('link', { name: en['enrol.signin'] })).toHaveAttribute('href', '/signin');
  });

  it('moves the link token out of the URL and into the header', async () => {
    sessionStorage.clear();
    history.replaceState(null, '', '/enrol?token=fromlink');
    serve([]);
    render(Page);
    expect(await screen.findByRole('heading', { name: 'Register a new passkey for owner' })).toBeVisible();
    expect(new Set(tokens())).toEqual(new Set(['fromlink']));
    expect(sessionStorage.getItem('aio.enrolToken')).toBe('fromlink');
    expect(replaceState).toHaveBeenCalledWith('/enrol', {});
    history.replaceState(null, '', '/');
  });

  it('reload on codes view warns before leaving', async () => {
    serve([passkey]);
    render(Page);
    const beforeUnload = () => {
      const event = new Event('beforeunload', { cancelable: true });
      window.dispatchEvent(event);
      return event.defaultPrevented;
    };
    // Nothing to lose while the passkeys are being added.
    expect(await screen.findByRole('button', { name: en['enrol.finish'] })).toBeVisible();
    expect(beforeUnload()).toBe(false);

    await fireEvent.click(screen.getByRole('button', { name: en['enrol.finish'] }));
    expect(await screen.findByText(codes[0])).toBeVisible();
    expect(beforeUnload()).toBe(true);

    await fireEvent.click(screen.getByLabelText(en['recovery.saved']));
    await fireEvent.click(screen.getByRole('button', { name: en['recovery.continue'] }));
    await screen.findByRole('link', { name: en['enrol.signin'] });
    expect(beforeUnload()).toBe(false);
  });

  it('a link that no longer works shows the not-found view', async () => {
    fetchMock.mockResolvedValue(json(404, { error: 'not_found', message: 'nope' }));
    render(Page);
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  });

  it('without a token it shows the not-found view', async () => {
    sessionStorage.clear();
    render(Page);
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
