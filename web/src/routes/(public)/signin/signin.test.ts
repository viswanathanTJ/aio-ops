import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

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

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

const fetchMock = vi.fn<typeof fetch>();
// The page asks /api/session once on mount; the sign-in flows below start after that.
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`).slice(1);
const bodyOf = (i: number) => JSON.parse(String(fetchMock.mock.calls[i + 1][1]?.body));
const signedOut = () => json(401, { error: 'unauthorized', message: 'Sign in.' });
const step = (id: string) => document.querySelector<HTMLElement>(`[data-step="${id}"]`)!;
const passkeyButton = () => screen.getByRole('button', { name: en['access.signin.passkey'] });
const otherToggle = () => screen.getByRole('button', { name: en['access.signin.other'] });

/** Renders the page and waits for the session load that enables the sign-in actions. */
async function renderPage() {
  const view = render(Page);
  await waitFor(() => expect(passkeyButton()).toBeEnabled());
  return view;
}

async function openPassword() {
  await fireEvent.click(otherToggle());
  await fireEvent.click(screen.getByRole('button', { name: en['access.signin.pwAndCode'] }));
}

async function submitPassword() {
  await openPassword();
  const pw = within(step('pw'));
  await fireEvent.input(pw.getByLabelText(en['access.signin.pw.username']), { target: { value: 'owner' } });
  await fireEvent.input(pw.getByLabelText(en['access.signin.pw.password']), { target: { value: 'hunter2' } });
  await fireEvent.click(pw.getByRole('button', { name: en['access.signin.continue'] }));
}

const digits = () =>
  Array.from(
    { length: 6 },
    (_, i) => within(step('totp')).getByLabelText(en['access.signin.totp.digit'].replace('{n}', String(i + 1))) as HTMLInputElement
  );

describe('sign-in page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
    sessionStorage.clear();
    clearSession();
    fetchMock.mockResolvedValueOnce(signedOut());
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('loads the session on mount and goes home when already signed in', async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json(200, { csrf_token: 'csrf-live', user }));
    await renderPage();
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(session.csrf).toBe('csrf-live');
    expect(fetchMock.mock.calls.map(([url]) => String(url))).toEqual(['/api/session']);
  });

  it('stays on the page when signed out', async () => {
    await renderPage();
    await waitFor(() => expect(session.loaded).toBe(true));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(goto).not.toHaveBeenCalled();
    expect(screen.getByRole('heading', { name: en['access.signin.title'] })).toBeInTheDocument();
    expect(screen.getByText(en['access.signin.sub'])).toBeInTheDocument();
  });

  it('chip_shows_server_host', async () => {
    await renderPage();
    expect(await screen.findByText(location.host)).toBeInTheDocument();
    await openPassword();
    // The chip belongs to the main view only.
    expect(screen.queryByText(location.host)).toBeNull();
  });

  it('foot_line_always_present', async () => {
    await renderPage();
    expect(screen.getByText(en['access.signin.foot'])).toBeInTheDocument();
    await openPassword();
    expect(screen.getByText(en['access.signin.foot'])).toBeVisible();
  });

  it('passkey_button_single_ceremony: two rapid clicks start one ceremony', async () => {
    const options = { publicKey: { challenge: 'abc', rpId: 'ops.example.com' } };
    const credential = { id: 'cred', response: {} };
    let finish!: (r: Response) => void;
    fetchMock
      .mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options }))
      .mockReturnValueOnce(new Promise((r) => (finish = r)));
    vi.mocked(startAuthentication).mockResolvedValue(credential as never);
    await renderPage();
    await waitFor(() => expect(session.loaded).toBe(true));
    const button = passkeyButton();
    // Both clicks land before the page re-renders the button as busy.
    void fireEvent.click(button);
    void fireEvent.click(button);
    await waitFor(() => expect(calls()).toEqual(['POST /api/auth/passkey/start', 'POST /api/auth/passkey/finish']));
    // Busy (disabled, aria-busy, waiting label) for the whole start → browser → finish call.
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('aria-busy', 'true');
    expect(button).toHaveTextContent(en['access.signin.waiting']);
    finish(json(200, signedIn));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(startAuthentication).toHaveBeenCalledTimes(1);
    expect(startAuthentication).toHaveBeenCalledWith({ optionsJSON: options.publicKey });
    expect(bodyOf(1)).toEqual({ challenge_id: 'ch1', credential });
    expect(session.csrf).toBe('csrf-9');
  });

  it('cancel_expands_other_ways_and_names_error', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options: { publicKey: {} } }));
    vi.mocked(startAuthentication).mockRejectedValue(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    await renderPage();
    expect(otherToggle()).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('button', { name: en['access.signin.pwAndCode'] })).toBeNull();
    await fireEvent.click(passkeyButton());
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(en['access.signin.cancelled']);
    expect(alert).toHaveTextContent(en['access.passkey.detail.NotAllowedError']);
    expect(alert).toHaveTextContent('Error: NotAllowedError');
    expect(otherToggle()).toHaveAttribute('aria-expanded', 'true');
    await waitFor(() => expect(passkeyButton()).toHaveFocus());
    expect(screen.getByRole('button', { name: en['access.signin.pwAndCode'] })).toBeVisible();
    expect(screen.getByRole('button', { name: en['access.signin.recoveryCode'] })).toBeVisible();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('other ways is a disclosure', async () => {
    await renderPage();
    const toggle = otherToggle();
    const panel = document.getElementById(toggle.getAttribute('aria-controls')!)!;
    expect(panel).not.toBeVisible();
    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(panel).toBeVisible();
    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
  });

  it('server_mismatch_shows_didnt_match', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options: { publicKey: {} } }))
      .mockResolvedValueOnce(json(401, { error: 'unauthorized', message: "That didn't match. Try again." }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    await renderPage();
    await fireEvent.click(passkeyButton());
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(en['access.signin.mismatch']);
    expect(alert).not.toHaveTextContent('Error:');
    expect(goto).not.toHaveBeenCalled();
  });

  it('password_then_totp_flow: password, then the 6-digit code, then home', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp', 'recovery'] }))
      .mockResolvedValueOnce(json(200, signedIn));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('totp')).toBeVisible());
    const boxes = digits();
    expect(boxes[0]).toHaveAttribute('autocomplete', 'one-time-code');
    for (const b of boxes) expect(b).toHaveAttribute('inputmode', 'numeric');
    expect(within(step('totp')).getByRole('group', { name: en['access.signin.totp.group'] })).toBeInTheDocument();
    for (const [i, d] of ['1', '2', '3', '4', '5', '6'].entries()) {
      await fireEvent.input(boxes[i], { target: { value: d } });
    }
    await fireEvent.click(within(step('totp')).getByRole('button', { name: en['access.signin.totp.verify'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(calls()).toEqual(['POST /api/auth/password', 'POST /api/auth/totp']);
    expect(bodyOf(0)).toEqual({ username: 'owner', password: 'hunter2' });
    expect(bodyOf(1)).toEqual({ ticket: 'tk', code: '123456' });
    expect(session.csrf).toBe('csrf-9');
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBeNull();
  });

  it('the code boxes auto-advance, go back on backspace and take a pasted code', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp'] }));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('totp')).toBeVisible());
    const boxes = digits();
    boxes[0].focus();
    await fireEvent.input(boxes[0], { target: { value: '4' } });
    expect(boxes[1]).toHaveFocus();
    await fireEvent.keyDown(boxes[1], { key: 'Backspace' });
    expect(boxes[0]).toHaveFocus();
    expect(boxes[0].value).toBe('');
    // Not digits: ignored.
    await fireEvent.input(boxes[0], { target: { value: 'a' } });
    expect(boxes[0].value).toBe('');
    const clipboardData = { getData: () => ' 987 654 ' };
    await fireEvent.paste(boxes[2], { clipboardData });
    expect(boxes.map((b) => b.value).join('')).toBe('987654');
    expect(boxes[5]).toHaveFocus();
    // An autofill that drops the whole code into one box fills them all.
    for (const b of boxes) await fireEvent.input(b, { target: { value: '' } });
    await fireEvent.input(boxes[0], { target: { value: '135790' } });
    expect(boxes.map((b) => b.value).join('')).toBe('135790');
    // Into a box that already holds a digit: the last six digits are the code.
    await fireEvent.input(boxes[3], { target: { value: '7246810' } });
    expect(boxes.map((b) => b.value).join('')).toBe('246810');
  });

  it('verify stays disabled until all six digits are in', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp'] }));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('totp')).toBeVisible());
    const verify = within(step('totp')).getByRole('button', { name: en['access.signin.totp.verify'] });
    expect(verify).toBeDisabled();
    await fireEvent.input(digits()[0], { target: { value: '12345' } });
    expect(verify).toBeDisabled();
    await fireEvent.input(digits()[5], { target: { value: '6' } });
    expect(verify).toBeEnabled();
  });

  it('totp_wrong_shows_tries_left, from the response message', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp'] }))
      .mockResolvedValueOnce(json(401, { error: 'unauthorized', message: "That didn't match. 2 tries left." }));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('totp')).toBeVisible());
    await fireEvent.input(digits()[0], { target: { value: '000000' } });
    await fireEvent.click(within(step('totp')).getByRole('button', { name: en['access.signin.totp.verify'] }));
    expect(await within(step('totp')).findByRole('alert')).toHaveTextContent("That didn't match. 2 tries left.");
    expect(digits().map((b) => b.value).join('')).toBe('');
    await waitFor(() => expect(digits()[0]).toHaveFocus());
  });

  it('locked_423_shows_countdown_from_retry_after', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fetchMock.mockResolvedValueOnce(
      json(429, { error: 'locked', message: 'Too many attempts. Try again in 15 minutes.' }, { 'retry-after': '900' })
    );
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('lock')).toBeVisible());
    const lock = within(step('lock'));
    expect(lock.getByRole('heading', { name: en['access.signin.lock.title'] })).toBeInTheDocument();
    expect(step('lock')).toHaveTextContent('Try again in 15:00.');
    await vi.advanceTimersByTimeAsync(61_000);
    expect(step('lock')).toHaveTextContent('Try again in 13:59.');
    await fireEvent.click(lock.getByRole('button', { name: en['access.signin.back'] }));
    await waitFor(() => expect(step('main')).toBeVisible());
  });

  it('rate_429_disables_retry_for_retry_after_seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fetchMock.mockResolvedValueOnce(json(429, { error: 'rate_limited', message: 'Too many requests.' }, { 'retry-after': '3' }));
    await renderPage();
    await fireEvent.click(passkeyButton());
    await waitFor(() => expect(step('rate')).toBeVisible());
    const rate = within(step('rate'));
    expect(rate.getByRole('heading', { name: en['access.signin.rate.title'] })).toBeInTheDocument();
    const retry = rate.getByRole('button', { name: 'Try again in 3 s' });
    expect(retry).toBeDisabled();
    await vi.advanceTimersByTimeAsync(2_000);
    expect(retry).toHaveTextContent('Try again in 1 s');
    expect(retry).toBeDisabled();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(retry).toHaveTextContent(en['access.signin.rate.retryNow']);
    expect(retry).toBeEnabled();
    await fireEvent.click(retry);
    await waitFor(() => expect(step('main')).toBeVisible());
  });

  it('recovery_code_signs_in by username from the first screen, and remembers how many are left', async () => {
    fetchMock.mockResolvedValueOnce(json(200, signedIn));
    await renderPage();
    await fireEvent.click(otherToggle());
    await fireEvent.click(screen.getByRole('button', { name: en['access.signin.recoveryCode'] }));
    const rec = within(step('rec'));
    await fireEvent.input(rec.getByLabelText(en['access.signin.pw.username']), { target: { value: 'owner' } });
    await fireEvent.input(rec.getByLabelText(en['access.signin.rec.code']), { target: { value: 'ABCDE-12345' } });
    await fireEvent.click(rec.getByRole('button', { name: en['access.signin.continue'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(calls()).toEqual(['POST /api/auth/recovery']);
    expect(bodyOf(0)).toEqual({ username: 'owner', code: 'ABCDE-12345' });
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBe('7');
  });

  it('goes to a same-origin next path after sign-in, never an outside one', async () => {
    history.replaceState(null, '', '/signin?next=%2Fdeploy%3Fx%3D1');
    fetchMock.mockResolvedValueOnce(json(200, signedIn));
    await renderPage();
    await fireEvent.click(otherToggle());
    await fireEvent.click(screen.getByRole('button', { name: en['access.signin.recoveryCode'] }));
    const rec = within(step('rec'));
    await fireEvent.input(rec.getByLabelText(en['access.signin.pw.username']), { target: { value: 'owner' } });
    await fireEvent.input(rec.getByLabelText(en['access.signin.rec.code']), { target: { value: 'ABCDE-12345' } });
    await fireEvent.click(rec.getByRole('button', { name: en['access.signin.continue'] }));
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/deploy?x=1'));
    history.replaceState(null, '', '/');
  });

  it('ignores an outside next when already signed in', async () => {
    history.replaceState(null, '', '/signin?next=%2F%2Fevil.example');
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json(200, { csrf_token: 'csrf-live', user }));
    await renderPage();
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    history.replaceState(null, '', '/');
  });

  it('an already signed-in visitor with a next goto cannot open goes home', async () => {
    history.replaceState(null, '', '/signin?next=%2Fnowhere');
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json(200, { csrf_token: 'csrf-live', user }));
    vi.mocked(goto).mockRejectedValueOnce(new Error('Not found')).mockResolvedValueOnce(undefined);
    render(Page);
    await waitFor(() => expect(vi.mocked(goto).mock.calls).toEqual([['/nowhere'], ['/']]));
    history.replaceState(null, '', '/');
  });

  it('keeps the sign-in actions disabled until the session has loaded', async () => {
    fetchMock.mockReset();
    let answer!: (r: Response) => void;
    fetchMock.mockReturnValueOnce(new Promise((r) => (answer = r)));
    render(Page);
    expect(passkeyButton()).toBeDisabled();
    await fireEvent.click(otherToggle());
    expect(screen.getByRole('button', { name: en['access.signin.pwAndCode'] })).toBeDisabled();
    expect(screen.getByRole('button', { name: en['access.signin.recoveryCode'] })).toBeDisabled();
    await fireEvent.click(passkeyButton());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    answer(signedOut());
    await waitFor(() => expect(passkeyButton()).toBeEnabled());
    expect(screen.getByRole('button', { name: en['access.signin.pwAndCode'] })).toBeEnabled();
  });

  it('a timed-out ticket on the code view goes back to the password view', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['totp'] }))
      .mockResolvedValueOnce(json(401, { error: 'ticket_expired', message: 'Your sign-in timed out. Start again.' }));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('totp')).toBeVisible());
    await fireEvent.input(digits()[0], { target: { value: '123456' } });
    await fireEvent.click(within(step('totp')).getByRole('button', { name: en['access.signin.totp.verify'] }));
    await waitFor(() => expect(step('pw')).toBeVisible());
    expect(await within(step('pw')).findByRole('alert')).toHaveTextContent(en['access.signin.expired']);
  });

  it('a passkey-only account is told to use its passkey', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { ticket: 'tk', methods: ['passkey'] }));
    await renderPage();
    await submitPassword();
    await waitFor(() => expect(step('main')).toBeVisible());
    expect(await within(step('main')).findByRole('alert')).toHaveTextContent(en['access.signin.passkeyOnly']);
  });

  it('recovery from the first screen starts from the username typed for the password', async () => {
    await renderPage();
    await openPassword();
    await fireEvent.input(within(step('pw')).getByLabelText(en['access.signin.pw.username']), { target: { value: ' owner ' } });
    await fireEvent.click(within(step('pw')).getByRole('button', { name: en['access.signin.usePasskey'] }));
    await fireEvent.click(screen.getByRole('button', { name: en['access.signin.recoveryCode'] }));
    const field = within(step('rec')).getByLabelText(en['access.signin.pw.username']) as HTMLInputElement;
    await waitFor(() => expect(field.value).toBe('owner'));
    // Still editable.
    await fireEvent.input(field, { target: { value: 'admin' } });
    expect(field.value).toBe('admin');
  });

  it('shows the forbidden copy when passkey sign-in is turned off', async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: 'forbidden', message: 'Passkey sign-in is turned off.' }));
    await renderPage();
    await fireEvent.click(passkeyButton());
    expect(await screen.findByRole('alert')).toHaveTextContent(en['error.forbidden']);
  });

  it('shows the network copy when a password submit cannot reach the server', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await renderPage();
    await submitPassword();
    expect(await within(step('pw')).findByRole('alert')).toHaveTextContent(en['error.network']);
  });

  it('moves focus to the new view heading, and back', async () => {
    await renderPage();
    await openPassword();
    await waitFor(() => expect(screen.getByRole('heading', { name: en['access.signin.pw.title'] })).toHaveFocus());
    await fireEvent.click(within(step('pw')).getByRole('button', { name: en['access.signin.usePasskey'] }));
    await waitFor(() => expect(screen.getByRole('heading', { name: en['access.signin.title'] })).toHaveFocus());
  });
});
