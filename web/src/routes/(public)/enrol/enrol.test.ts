import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(async () => ({ id: 'cred' }))
}));

import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const codes = Array.from({ length: 10 }, (_, i) => `CODE${i}-ABCDE`);

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();

/** Answers the enrolment API; `passkeys` is what the server reports as registered so far. */
function serve(passkeys: unknown[]) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    expect((init?.headers as Record<string, string>)['x-enrol-token']).toBe('tok');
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
