import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn()
}));

import { goto } from '$app/navigation';
import { clearSession } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const owner = { username: 'owner', display_name: 'Owner', email: null };
const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const base = {
  owner,
  passkeys: [passkey],
  recovery_generated: false,
  recovery_acknowledged: false,
  kit_downloaded: false,
  allowlist_decision: null,
  password_set: false,
  totp_enabled: false,
  client_ip: '203.0.113.5',
  client_ip_is_proxy: false,
  can_finish: false
};
const codesOf = (prefix: string) => Array.from({ length: 10 }, (_, i) => `${prefix}${String(i).padStart(4, '0')}-ABCDE`);

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);

/** The `x-setup-token` header of every call so far (asserted in the tests, never inside the mock). */
const tokens = () => fetchMock.mock.calls.map(([, init]) => (init?.headers as Record<string, string>)['x-setup-token']);

/** Answers the setup API from `state`, which the test may change between calls. */
function serve(
  state: Record<string, unknown>,
  generated: string[][] = [],
  custom: (route: string, init?: RequestInit) => Response | undefined = () => undefined
) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    const answer = custom(route, init);
    if (answer) return answer;
    if (route === 'GET /api/setup/state') return json(200, state);
    if (route === 'POST /api/setup/recovery/generate') return json(200, { codes: generated.shift() ?? codesOf('ZZ') });
    return new Response(null, { status: 204 });
  });
}

describe('setup wizard', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    sessionStorage.clear();
    sessionStorage.setItem('aio.setupToken', 'tok');
    clearSession();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    history.replaceState(null, '', '/');
  });

  it('finish disabled until can_finish', async () => {
    serve({ ...base, owner: null, passkeys: [] });
    const first = render(Page);
    expect(await screen.findByRole('button', { name: en['setup.finish'] })).toBeDisabled();
    first.unmount();

    serve({
      ...base,
      recovery_generated: true,
      recovery_acknowledged: true,
      kit_downloaded: true,
      allowlist_decision: 'skipped',
      can_finish: true
    });
    render(Page);
    await waitFor(() => expect(screen.getByRole('button', { name: en['setup.finish'] })).toBeEnabled());
  });

  it('warns on the allowlist step when the address is the proxy', async () => {
    const ready = { recovery_generated: true, recovery_acknowledged: true, kit_downloaded: true };
    serve({ ...base, ...ready, client_ip: '127.0.0.1', client_ip_is_proxy: true });
    const first = render(Page);
    expect(await screen.findByText(en['allowlist.proxyWarning'].replace('{ip}', '127.0.0.1'))).toBeVisible();
    first.unmount();
    serve({ ...base, ...ready });
    render(Page);
    expect(await screen.findByRole('heading', { name: en['setup.allowlist.title'] })).toBeVisible();
    expect(screen.queryByText(/reverse proxy, not as you/)).toBeNull();
  });

  it('skip shows the warning text', async () => {
    serve({ ...base, recovery_generated: true, recovery_acknowledged: true, kit_downloaded: true });
    render(Page);
    expect(await screen.findByRole('heading', { name: en['setup.allowlist.title'] })).toBeVisible();
    expect(screen.queryByText(en['setup.allowlist.skipWarning'])).toBeNull();
    await fireEvent.click(screen.getByLabelText(en['setup.allowlist.skip']));
    expect(screen.getByText(en['setup.allowlist.skipWarning'])).toBeVisible();
    expect(en['setup.allowlist.skipWarning']).toBe(
      'Without an IP allowlist, anyone on the internet can reach your login page. You can add one later in Security.'
    );
  });

  it('second passkey step shows the fixed copy', async () => {
    serve(base);
    render(Page);
    expect(await screen.findByText("Add a second passkey so losing one device doesn't lock you out.")).toBeVisible();
    expect(screen.getByRole('button', { name: 'Add another' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Skip for now' })).toBeVisible();
  });

  it('reload between ack and kit regenerates and asks to save again', async () => {
    const fresh = codesOf('NEW');
    serve({ ...base, recovery_generated: true, recovery_acknowledged: true, kit_downloaded: false }, [fresh]);
    render(Page);
    expect(await screen.findByRole('heading', { name: en['setup.recovery.title'] })).toBeVisible();
    for (const code of fresh) expect(screen.getByText(code)).toBeVisible();
    expect(calls()).toContain('POST /api/setup/recovery/generate');
    // The acknowledgement was cleared with the old set: the person has to confirm again.
    expect(screen.getByLabelText(en['recovery.saved'])).not.toBeChecked();
    expect(screen.getByRole('button', { name: en['recovery.continue'] })).toBeDisabled();
  });

  it('keeps the token out of the address bar', async () => {
    sessionStorage.clear();
    history.replaceState(null, '', '/setup?token=from-link');
    fetchMock.mockImplementation(async () => json(200, { ...base, owner: null, passkeys: [] }));
    render(Page);
    await screen.findByRole('heading', { name: en['setup.owner.title'] });
    expect(new Set(tokens())).toEqual(new Set(['from-link']));
    expect(location.search).toBe('');
    expect(sessionStorage.getItem('aio.setupToken')).toBe('from-link');
  });

  it('shows not found without a token or when the server answers 404', async () => {
    sessionStorage.clear();
    const first = render(Page);
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
    expect(fetchMock).not.toHaveBeenCalled();
    first.unmount();

    sessionStorage.setItem('aio.setupToken', 'tok');
    fetchMock.mockResolvedValue(json(404, { error: 'not_found', message: 'Not found.' }));
    render(Page);
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  });

  it('step 6 self-block 409 shows TypedConfirm and re-posts with confirm_self_block', async () => {
    const state = { ...base, recovery_generated: true, recovery_acknowledged: true, kit_downloaded: true };
    const posted: Record<string, unknown>[] = [];
    serve(state, [], (route, init) => {
      if (route !== 'POST /api/setup/allowlist') return undefined;
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posted.push(body);
      if (body.confirm_self_block) {
        Object.assign(state, { allowlist_decision: 'ranges' });
        return new Response(null, { status: 204 });
      }
      return json(409, { error: 'self_block', message: "Those ranges don't include your address." });
    });
    render(Page);
    await fireEvent.click(await screen.findByLabelText(en['setup.allowlist.ranges']));
    await fireEvent.input(screen.getByLabelText(en['setup.allowlist.rangesLabel']), {
      target: { value: '198.51.100.0/24' }
    });
    await fireEvent.click(screen.getByRole('button', { name: en['setup.allowlist.save'] }));

    const phrase = en['setup.allowlist.lockoutPhrase'];
    const confirm = await screen.findByRole('button', { name: en['typed.confirm'] });
    expect(confirm).toBeDisabled();
    expect(screen.queryByRole('button', { name: en['setup.allowlist.save'] })).toBeNull();
    expect(posted).toEqual([{ decision: 'ranges', ranges: ['198.51.100.0/24'] }]);

    await fireEvent.input(screen.getByLabelText(en['setup.allowlist.lockoutLabel']), { target: { value: phrase } });
    await fireEvent.click(confirm);
    await waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[1]).toEqual({ decision: 'ranges', ranges: ['198.51.100.0/24'], confirm_self_block: true });
    // The wizard moved on to the password step.
    expect(await screen.findByRole('heading', { name: en['setup.password.title'] })).toBeVisible();
  });

  it('shows the 409 wording once', async () => {
    const state = { ...base, recovery_generated: true, recovery_acknowledged: true, kit_downloaded: true };
    serve(state, [], (route) =>
      route === 'POST /api/setup/allowlist'
        ? json(409, { error: 'self_block', message: "Those ranges don't include your address." })
        : undefined
    );
    render(Page);
    await fireEvent.click(await screen.findByLabelText(en['setup.allowlist.ranges']));
    await fireEvent.input(screen.getByLabelText(en['setup.allowlist.rangesLabel']), { target: { value: '198.51.100.0/24' } });
    await fireEvent.click(screen.getByRole('button', { name: en['setup.allowlist.save'] }));
    await screen.findByRole('button', { name: en['typed.confirm'] });
    expect(screen.getAllByText(/Those ranges don't include your address/)).toHaveLength(1);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('only token 404s switch to not-found', async () => {
    serve({ ...base, owner: null, passkeys: [] }, [], (route) =>
      route === 'POST /api/setup/owner' ? json(404, { error: 'not_found', message: 'Not found.' }) : undefined
    );
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['setup.owner.username']), { target: { value: 'owner' } });
    await fireEvent.input(screen.getByLabelText(en['setup.owner.name']), { target: { value: 'Owner' } });
    await fireEvent.click(screen.getByRole('button', { name: en['setup.owner.save'] }));
    // The token still works (the state call answers), so this 404 is an ordinary failure.
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.internal']);
    expect(screen.queryByRole('heading', { name: en['error.notFound.title'] })).toBeNull();
    expect(screen.getByRole('heading', { name: en['setup.owner.title'] })).toBeVisible();
  });

  it('a 404 that comes with a dead token shows not-found', async () => {
    let tokenDead = false;
    serve({ ...base, owner: null, passkeys: [] }, [], (route) => {
      if (route === 'POST /api/setup/owner') {
        tokenDead = true;
        return json(404, { error: 'not_found', message: 'Not found.' });
      }
      return tokenDead ? json(404, { error: 'not_found', message: 'Not found.' }) : undefined;
    });
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['setup.owner.username']), { target: { value: 'owner' } });
    await fireEvent.input(screen.getByLabelText(en['setup.owner.name']), { target: { value: 'Owner' } });
    await fireEvent.click(screen.getByRole('button', { name: en['setup.owner.save'] }));
    expect(await screen.findByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  });

  it('finish redirect timer is cleared on unmount', async () => {
    const state = {
      ...base,
      recovery_generated: true,
      recovery_acknowledged: true,
      kit_downloaded: true,
      allowlist_decision: 'skipped',
      can_finish: true
    };
    const signedIn = { user: { id: 'u1', username: 'owner', display_name: 'Owner', role: 'owner' }, csrf_token: 'c', recovery_codes_left: 10 };
    serve(state, [], (route) => (route === 'POST /api/setup/finish' ? json(200, signedIn) : undefined));
    render(Page);
    const finish = await screen.findByRole('button', { name: en['setup.finish'] });
    await waitFor(() => expect(finish).toBeEnabled());
    const started = vi.spyOn(globalThis, 'setTimeout');
    const cleared = vi.spyOn(globalThis, 'clearTimeout');
    await fireEvent.click(finish);
    expect(await screen.findByText(en['setup.complete'])).toBeVisible();
    const redirect = started.mock.calls.findIndex(([, ms]) => ms === 1500);
    expect(redirect).toBeGreaterThanOrEqual(0);
    cleanup();
    expect(cleared).toHaveBeenCalledWith(started.mock.results[redirect].value);
    expect(goto).not.toHaveBeenCalled();
  });

  it('step 7 sets a password then confirms TOTP', async () => {
    const state: Record<string, unknown> = {
      ...base,
      recovery_generated: true,
      recovery_acknowledged: true,
      kit_downloaded: true,
      allowlist_decision: 'skipped',
      can_finish: true
    };
    const enrolment = { enrolment_id: 'en1', otpauth_uri: 'otpauth://totp/x', qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"/>', secret: 'JBSWY3DPEHPK3PXP' };
    const bodies: Record<string, unknown> = {};
    serve(state, [], (route, init) => {
      if (init?.body) bodies[route] = JSON.parse(String(init.body));
      if (route === 'POST /api/setup/password') {
        Object.assign(state, { password_set: true });
        return new Response(null, { status: 204 });
      }
      if (route === 'POST /api/setup/totp/start') return json(200, enrolment);
      if (route === 'POST /api/setup/totp/confirm') {
        Object.assign(state, { totp_enabled: true });
        return new Response(null, { status: 204 });
      }
      return undefined;
    });
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['setup.password.label']), {
      target: { value: 'correct horse battery' }
    });
    await fireEvent.click(screen.getByRole('button', { name: en['setup.password.save'] }));

    await fireEvent.input(await screen.findByLabelText(en['totp.code']), { target: { value: ' 123456 ' } });
    await fireEvent.click(screen.getByRole('button', { name: en['totp.confirm'] }));

    expect(await screen.findByText(en['totp.done'])).toBeVisible();
    expect(bodies['POST /api/setup/password']).toEqual({ password: 'correct horse battery' });
    expect(bodies['POST /api/setup/totp/confirm']).toEqual({ enrolment_id: 'en1', code: '123456' });
    const order = calls();
    expect(order.indexOf('POST /api/setup/password')).toBeLessThan(order.indexOf('POST /api/setup/totp/start'));
    expect(order.indexOf('POST /api/setup/totp/start')).toBeLessThan(order.indexOf('POST /api/setup/totp/confirm'));
  });
});
