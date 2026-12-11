import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn()
}));
vi.mock('#lib/download.ts', () => ({ saveBlob: vi.fn() }));

import { startRegistration } from '@simplewebauthn/browser';
import { goto } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { toasts } from '#lib/brand/index.ts';
import { saveBlob } from '#lib/download.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const owner = { username: 'owner', display_name: 'Owner', email: null };
const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const base = {
  owner: null as typeof owner | null,
  passkeys: [] as (typeof passkey)[],
  recovery_generated: false,
  recovery_acknowledged: false,
  kit_downloaded: false,
  client_ip: '203.0.113.5',
  client_ip_is_proxy: false,
  can_finish: false
};
const allDone = {
  ...base,
  owner,
  passkeys: [passkey],
  recovery_generated: true,
  recovery_acknowledged: true,
  kit_downloaded: true,
  can_finish: true
};
const signedIn = {
  user: { id: 'u1', username: 'owner', display_name: 'Owner', role: 'owner' },
  csrf_token: 'c',
  recovery_codes_left: 10
};
const codesOf = (prefix: string) => Array.from({ length: 10 }, (_, i) => `${prefix}${String(i).padStart(4, '0')}-ABCDE`);

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);
const posts = () => calls().filter((c) => c.startsWith('POST '));
const tokens = () => fetchMock.mock.calls.map(([, init]) => (init?.headers as Record<string, string>)['x-setup-token']);

/** Answers the setup API from `state`, which a test may change between calls. Ack and kit follow the server's order rule. */
function serve(
  state: Record<string, unknown>,
  generated: string[][] = [],
  custom: (route: string, init?: RequestInit) => Response | undefined = () => undefined
) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    const answer = custom(route, init);
    if (answer) return answer;
    switch (route) {
      case 'GET /api/setup/state':
        return json(200, state);
      case 'POST /api/setup/recovery/generate':
        Object.assign(state, { recovery_generated: true, recovery_acknowledged: false, kit_downloaded: false, can_finish: false });
        return json(200, { codes: generated.shift() ?? codesOf('ZZ') });
      case 'POST /api/setup/recovery/ack':
        Object.assign(state, { recovery_acknowledged: true });
        return new Response(null, { status: 204 });
      case 'POST /api/setup/recovery/kit-downloaded':
        if (!state.recovery_acknowledged) return json(409, { error: 'conflict', message: 'Confirm you saved your recovery codes first.' });
        Object.assign(state, { kit_downloaded: true, can_finish: true });
        return new Response(null, { status: 204 });
      case 'POST /api/setup/passkey/start':
        return json(200, { challenge_id: 'ch1', options: { publicKey: {} } });
      case 'POST /api/setup/passkey/finish':
        Object.assign(state, { passkeys: [passkey] });
        return json(200, { passkeys: [passkey] });
      default:
        return new Response(null, { status: 204 });
    }
  });
}

const visibleHeading = (name: string) => screen.findByRole('heading', { name });
const button = (name: string) => screen.getByRole('button', { name });

/** Lets pending fetch promises and Svelte updates settle while timers are faked. */
async function settle() {
  for (let i = 0; i < 20; i++) await vi.advanceTimersByTimeAsync(0);
}

describe('setup page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
    sessionStorage.clear();
    sessionStorage.setItem('aio.setupToken', 'tok');
    clearSession();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    history.replaceState(null, '', '/');
  });

  it('welcome leads to the account step', async () => {
    serve({ ...base });
    render(Page);
    await visibleHeading(en['access.setup.welcome.title']);
    expect(screen.queryByRole('progressbar')).toBeNull();
    await fireEvent.click(button(en['access.setup.welcome.cta']));
    expect(await visibleHeading(en['access.setup.account.title'])).toBeVisible();
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '1');
    expect(screen.getByText('1 of 3')).toBeVisible();
  });

  it('email_field_optional_type_email', async () => {
    const state = { ...base };
    const bodies: unknown[] = [];
    serve(state, [], (route, init) => {
      if (route !== 'POST /api/setup/owner') return undefined;
      bodies.push(JSON.parse(String(init?.body)));
      Object.assign(state, { owner });
      return new Response(null, { status: 204 });
    });
    render(Page);
    await fireEvent.click(await screen.findByRole('button', { name: en['access.setup.welcome.cta'] }));
    await visibleHeading(en['access.setup.account.title']);

    const email = screen.getByRole('textbox', { name: /Email/ });
    const label = email.closest('.b-field')?.querySelector('label');
    expect(label?.textContent?.replace(/\s+/g, ' ').trim()).toBe(`${en['access.setup.account.email']} ${en['access.brand.optional']}`);
    expect(label?.querySelector('em')).toHaveTextContent(en['access.brand.optional']);
    expect(email).toHaveAttribute('type', 'email');
    expect(email).toHaveAttribute('inputmode', 'email');
    expect(email).toHaveAttribute('autocomplete', 'email');
    expect(email).toHaveAttribute('enterkeyhint');
    expect(email).not.toBeRequired();

    const name = screen.getByRole('textbox', { name: en['access.setup.account.name'] });
    const user = screen.getByRole('textbox', { name: en['access.setup.account.username'] });
    for (const el of [name, user]) {
      expect(el).toBeRequired();
      for (const attr of ['type', 'inputmode', 'autocomplete', 'enterkeyhint']) expect(el).toHaveAttribute(attr);
    }
    expect(user).toHaveClass('mono');
    expect(user).toHaveAttribute('autocomplete', 'username');

    await fireEvent.input(name, { target: { value: ' Owner ' } });
    await fireEvent.input(user, { target: { value: 'owner' } });
    await fireEvent.click(button(en['access.setup.continue']));
    expect(await visibleHeading(en['access.setup.passkey.title'])).toBeVisible();
    expect(bodies).toEqual([{ username: 'owner', display_name: 'Owner', email: null }]);
    expect(new Set(tokens())).toEqual(new Set(['tok']));
  });

  it('an owner already saved can still edit the account step', async () => {
    serve({ ...base, owner: { ...owner, email: 'owner@example.com' } });
    render(Page);
    await visibleHeading(en['access.setup.passkey.title']);
    expect(screen.getByText('2 of 3')).toBeVisible();
    await fireEvent.click(button(en['access.setup.back']));
    await visibleHeading(en['access.setup.account.title']);
    expect(screen.getByRole('textbox', { name: en['access.setup.account.username'] })).toHaveValue('owner');
    expect(screen.getByRole('textbox', { name: /Email/ })).toHaveValue('owner@example.com');
  });

  it('passkey_cancel_shows_cancelled_and_retry', async () => {
    serve({ ...base, owner });
    vi.mocked(startRegistration).mockRejectedValue(new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError'));
    render(Page);
    await visibleHeading(en['access.setup.passkey.title']);
    await fireEvent.click(button(en['access.setup.passkey.cta']));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Cancelled. Nothing was saved. Try again, or use another browser or a security key.');
    expect(alert).toHaveTextContent(en['access.passkey.detail.NotAllowedError']);
    expect(alert).toHaveTextContent('Error: NotAllowedError');
    expect(button('Try again')).toBeEnabled();
    expect(calls()).not.toContain('POST /api/setup/passkey/finish');
  });

  it('a non-cancel passkey rejection shows the error detail and retry, not "Cancelled"', async () => {
    serve({ ...base, owner });
    vi.mocked(startRegistration).mockRejectedValue(new DOMException('Invalid domain.', 'SecurityError'));
    render(Page);
    await visibleHeading(en['access.setup.passkey.title']);
    await fireEvent.click(button(en['access.setup.passkey.cta']));

    const alert = await screen.findByRole('alert');
    expect(alert).not.toHaveTextContent('Cancelled');
    expect(alert).toHaveTextContent(en['access.passkey.detail.SecurityError']);
    expect(alert).toHaveTextContent('Error: SecurityError');
    expect(button('Try again')).toBeEnabled();
  });

  it('a server failure on the passkey step shows the server text, not the device detail', async () => {
    serve({ ...base, owner }, [], (route) =>
      route === 'POST /api/setup/passkey/finish' ? json(409, { error: 'conflict', message: 'That passkey did not verify.' }) : undefined
    );
    vi.mocked(startRegistration).mockResolvedValue({ id: 'cred' } as never);
    render(Page);
    await visibleHeading(en['access.setup.passkey.title']);
    await fireEvent.click(button(en['access.setup.passkey.cta']));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('That passkey did not verify.');
    expect(alert).not.toHaveTextContent('Error:');
  });

  it('passkey_success_auto_advances_after_900ms', async () => {
    serve({ ...base, owner }, [codesOf('PK')]);
    vi.mocked(startRegistration).mockResolvedValue({ id: 'cred' } as never);
    render(Page);
    await visibleHeading(en['access.setup.passkey.title']);

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    await fireEvent.click(button(en['access.setup.passkey.cta']));
    await settle();
    expect(screen.getByRole('button', { name: en['access.setup.passkey.created'] })).toBeDisabled();
    expect(screen.getByRole('heading', { name: en['access.setup.passkey.title'] })).toBeVisible();

    await vi.advanceTimersByTimeAsync(899);
    expect(screen.getByRole('heading', { name: en['access.setup.passkey.title'] })).toBeVisible();
    await vi.advanceTimersByTimeAsync(1);
    await settle();
    expect(screen.getByRole('heading', { name: en['access.setup.recovery.title'] })).toBeVisible();
    expect(screen.getByText('PK0000-ABCDE')).toBeVisible();
    expect(posts()).toEqual([
      'POST /api/setup/passkey/start',
      'POST /api/setup/passkey/finish',
      'POST /api/setup/recovery/generate'
    ]);
  });

  it('finish_disabled_until_ack_and_kit', async () => {
    // Kit first, then the checkbox: the kit is recorded only after the acknowledgement.
    const fresh = codesOf('NEW');
    serve({ ...base, owner, passkeys: [passkey] }, [fresh]);
    const first = render(Page);
    await visibleHeading(en['access.setup.recovery.title']);
    const finish = await screen.findByRole('button', { name: en['access.setup.recovery.finish'] });
    await waitFor(() => expect(screen.getByText('NEW0009-ABCDE')).toBeVisible());
    expect(finish).toBeDisabled();

    await fireEvent.click(button(en['access.setup.recovery.kit']));
    expect(saveBlob).toHaveBeenCalledTimes(1);
    expect(toasts.current?.msg).toBe(en['access.setup.recovery.kitDone']);
    const kit = await (vi.mocked(saveBlob).mock.calls[0][0] as Blob).text();
    for (const code of fresh) expect(kit).toContain(code);
    expect(vi.mocked(saveBlob).mock.calls[0][1]).toBe('aio-ops-recovery-kit.txt');
    expect(finish).toBeDisabled();
    expect(posts()).not.toContain('POST /api/setup/recovery/kit-downloaded');

    await fireEvent.click(screen.getByRole('checkbox', { name: en['access.setup.recovery.ack'] }));
    await waitFor(() => expect(finish).toBeEnabled());
    expect(posts().slice(-2)).toEqual(['POST /api/setup/recovery/ack', 'POST /api/setup/recovery/kit-downloaded']);

    // Unticking the box disables Finish again.
    await fireEvent.click(screen.getByRole('checkbox', { name: en['access.setup.recovery.ack'] }));
    expect(finish).toBeDisabled();
    first.unmount();

    // Checkbox first, then the kit.
    fetchMock.mockClear();
    serve({ ...base, owner, passkeys: [passkey] }, [codesOf('TWO')]);
    render(Page);
    await visibleHeading(en['access.setup.recovery.title']);
    await waitFor(() => expect(screen.getByText('TWO0000-ABCDE')).toBeVisible());
    await fireEvent.click(screen.getByRole('checkbox', { name: en['access.setup.recovery.ack'] }));
    await waitFor(() => expect(posts()).toContain('POST /api/setup/recovery/ack'));
    const finish2 = button(en['access.setup.recovery.finish']);
    expect(finish2).toBeDisabled();
    await fireEvent.click(button(en['access.setup.recovery.kit']));
    await waitFor(() => expect(finish2).toBeEnabled());
    expect(posts()).toEqual([
      'POST /api/setup/recovery/generate',
      'POST /api/setup/recovery/ack',
      'POST /api/setup/recovery/kit-downloaded'
    ]);
  });

  it('copy puts the codes on the clipboard and says so', async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    serve({ ...base, owner, passkeys: [passkey] }, [codesOf('CP')]);
    render(Page);
    await waitFor(() => expect(screen.getByText('CP0000-ABCDE')).toBeVisible());
    await fireEvent.click(button(en['access.setup.recovery.copy']));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(codesOf('CP').join('\n')));
    await waitFor(() => expect(toasts.current?.msg).toBe(en['access.setup.recovery.copied']));
  });

  it('reload after the codes were shown regenerates them and asks again', async () => {
    serve({ ...base, owner, passkeys: [passkey], recovery_generated: true, recovery_acknowledged: true }, [codesOf('RE')]);
    render(Page);
    await waitFor(() => expect(screen.getByText('RE0000-ABCDE')).toBeVisible());
    expect(posts()).toEqual(['POST /api/setup/recovery/generate']);
    expect(screen.getByRole('checkbox', { name: en['access.setup.recovery.ack'] })).not.toBeChecked();
    expect(button(en['access.setup.recovery.finish'])).toBeDisabled();
  });

  it('codes that replace an earlier set say the old ones no longer work', async () => {
    serve({ ...base, owner, passkeys: [passkey], recovery_generated: true }, [codesOf('RP')]);
    render(Page);
    await waitFor(() => expect(screen.getByText('RP0000-ABCDE')).toBeVisible());
    expect(screen.getByText(en['access.setup.recovery.replaced'])).toBeVisible();
  });

  it('first codes carry no replaced warning', async () => {
    serve({ ...base, owner, passkeys: [passkey] }, [codesOf('FS')]);
    render(Page);
    await waitFor(() => expect(screen.getByText('FS0000-ABCDE')).toBeVisible());
    expect(screen.queryByText(en['access.setup.recovery.replaced'])).toBeNull();
  });

  it('the recovery screen counts the passkeys on the account', async () => {
    serve({ ...base, owner, passkeys: [passkey] }, [codesOf('PK')]);
    const one = render(Page);
    await waitFor(() => expect(screen.getByText('PK0000-ABCDE')).toBeVisible());
    expect(screen.getByText(en['access.setup.recovery.passkeyOne'].replace('{n}', '1'))).toBeVisible();
    one.unmount();
    fetchMock.mockReset();
    serve({ ...base, owner, passkeys: [passkey, { ...passkey, id: 'p2' }] }, [codesOf('PM')]);
    render(Page);
    await waitFor(() => expect(screen.getByText('PM0000-ABCDE')).toBeVisible());
    expect(screen.getByText(en['access.setup.recovery.passkeyMany'].replace('{n}', '2'))).toBeVisible();
  });

  it('a failed generate offers Try again, which shows the codes', async () => {
    let failOnce = true;
    serve({ ...base, owner, passkeys: [passkey] }, [codesOf('TA')], (route) => {
      if (route === 'POST /api/setup/recovery/generate' && failOnce) {
        failOnce = false;
        return json(500, { error: 'internal', message: 'Something went wrong on the server.' });
      }
      return undefined;
    });
    render(Page);
    const retry = await screen.findByRole('button', { name: en['access.setup.recovery.retry'] });
    expect(screen.getByRole('alert')).toBeInTheDocument();
    await fireEvent.click(retry);
    await waitFor(() => expect(screen.getByText('TA0000-ABCDE')).toBeVisible());
    expect(screen.queryByRole('button', { name: en['access.setup.recovery.retry'] })).toBeNull();
    expect(posts()).toEqual(['POST /api/setup/recovery/generate', 'POST /api/setup/recovery/generate']);
    expect(screen.queryByText(en['access.setup.recovery.replaced'])).toBeNull();
  });

  it('resume with codes saved and kit downloaded keeps them and allows Finish', async () => {
    serve({ ...allDone });
    render(Page);
    await visibleHeading(en['access.setup.recovery.title']);
    await waitFor(() => expect(button(en['access.setup.recovery.finish'])).toBeEnabled());
    expect(posts()).toEqual([]);
  });

  it('done_shows_ip_line_unless_proxy', async () => {
    serve({ ...allDone }, [], (route) =>
      route === 'POST /api/setup/finish' ? json(200, { ...signedIn, setup_ip: '203.0.113.7' }) : undefined
    );
    const first = render(Page);
    const finish = await screen.findByRole('button', { name: en['access.setup.recovery.finish'] });
    await waitFor(() => expect(finish).toBeEnabled());
    await fireEvent.click(finish);
    const done = (await visibleHeading(en['access.setup.done.title'])).closest('[data-step]') as HTMLElement;
    expect(done).toBeVisible();
    expect(within(done).getByText('203.0.113.7')).toHaveClass('mono');
    expect(done).toHaveTextContent('Your IP 203.0.113.7 is saved for when you turn on the IP allowlist.');
    expect(within(done).getByRole('link', { name: en['access.setup.done.cta'] })).toHaveAttribute('href', '/');
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(session.csrf).toBe('c');
    expect(sessionStorage.getItem('aio.setupToken')).toBeNull();
    expect(goto).not.toHaveBeenCalled();
    first.unmount();

    // Behind a proxy that hides the address, nothing was saved and the line is gone.
    sessionStorage.setItem('aio.setupToken', 'tok');
    serve({ ...allDone, client_ip: '127.0.0.1', client_ip_is_proxy: true }, [], (route) =>
      route === 'POST /api/setup/finish' ? json(200, { ...signedIn, setup_ip: null }) : undefined
    );
    render(Page);
    const finish2 = await screen.findByRole('button', { name: en['access.setup.recovery.finish'] });
    await waitFor(() => expect(finish2).toBeEnabled());
    await fireEvent.click(finish2);
    await visibleHeading(en['access.setup.done.title']);
    expect(screen.queryByText(/is saved for when you turn on/)).toBeNull();
    expect(screen.queryByText('127.0.0.1')).toBeNull();
  });

  it('keeps the token out of the address bar', async () => {
    sessionStorage.clear();
    history.replaceState(null, '', '/setup?token=from-link');
    serve({ ...base });
    render(Page);
    await visibleHeading(en['access.setup.welcome.title']);
    expect(new Set(tokens())).toEqual(new Set(['from-link']));
    expect(location.search).toBe('');
    expect(sessionStorage.getItem('aio.setupToken')).toBe('from-link');
  });

  it('shows not found without a token or when the server answers 404', async () => {
    sessionStorage.clear();
    const first = render(Page);
    expect(await visibleHeading(en['error.notFound.title'])).toBeVisible();
    expect(fetchMock).not.toHaveBeenCalled();
    first.unmount();

    sessionStorage.setItem('aio.setupToken', 'tok');
    fetchMock.mockResolvedValue(json(404, { error: 'not_found', message: 'Not found.' }));
    render(Page);
    expect(await visibleHeading(en['error.notFound.title'])).toBeVisible();
  });

  async function submitOwner() {
    await fireEvent.click(await screen.findByRole('button', { name: en['access.setup.welcome.cta'] }));
    await fireEvent.input(screen.getByRole('textbox', { name: en['access.setup.account.name'] }), { target: { value: 'Owner' } });
    await fireEvent.input(screen.getByRole('textbox', { name: en['access.setup.account.username'] }), { target: { value: 'owner' } });
    await fireEvent.click(button(en['access.setup.continue']));
  }

  it('only token 404s switch to not-found', async () => {
    serve({ ...base }, [], (route) =>
      route === 'POST /api/setup/owner' ? json(404, { error: 'not_found', message: 'Not found.' }) : undefined
    );
    render(Page);
    await submitOwner();
    // The token still works (the state call answers), so this 404 is an ordinary failure.
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.internal']);
    expect(screen.queryByRole('heading', { name: en['error.notFound.title'] })).toBeNull();
    expect(screen.getByRole('heading', { name: en['access.setup.account.title'] })).toBeVisible();
  });

  it('a 404 that comes with a dead token shows not-found', async () => {
    let tokenDead = false;
    serve({ ...base }, [], (route) => {
      if (route === 'POST /api/setup/owner') {
        tokenDead = true;
        return json(404, { error: 'not_found', message: 'Not found.' });
      }
      return tokenDead ? json(404, { error: 'not_found', message: 'Not found.' }) : undefined;
    });
    render(Page);
    await submitOwner();
    expect(await visibleHeading(en['error.notFound.title'])).toBeVisible();
  });
});
