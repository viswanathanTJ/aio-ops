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
import { SigninFailure } from './http.ts';
import { createSigninMachine, formatClock, type SigninCall } from './machine.svelte.ts';
import { safeNext } from './next.ts';

const user = { id: 'u1', username: 'owner', display_name: 'Owner', role: 'owner' };
const signedIn = { csrf_token: 'csrf-9', recovery_codes_left: 7, user };
const challenge = { challenge_id: 'ch1', options: { publicKey: { challenge: 'abc' } } };

/** A fake transport: answers each path from `routes` (a value, or an error to throw), and records the calls. */
function transport(routes: Record<string, unknown[]>) {
  const calls: [string, unknown][] = [];
  const call = vi.fn(async (path: string, body: unknown) => {
    calls.push([path, body]);
    const queue = routes[path];
    if (!queue?.length) throw new Error(`unexpected ${path}`);
    const next = queue.shift();
    if (next instanceof Error) throw next;
    return next;
  });
  return { call: call as unknown as SigninCall, calls, mock: call };
}

const mismatch = () => new SigninFailure(401, 'unauthorized', "That didn't match. Try again.", null);

describe('sign-in machine', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    sessionStorage.clear();
    clearSession();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('passkey_button_single_ceremony: a second start while one runs is ignored', async () => {
    const { call, calls } = transport({
      '/api/auth/passkey/start': [challenge, challenge],
      '/api/auth/passkey/finish': [signedIn, signedIn]
    });
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    const m = createSigninMachine(call);
    const a = m.signInWithPasskey();
    expect(m.busy).toBe(true);
    const b = m.signInWithPasskey();
    await Promise.all([a, b]);
    expect(startAuthentication).toHaveBeenCalledTimes(1);
    expect(calls.map(([p]) => p)).toEqual(['/api/auth/passkey/start', '/api/auth/passkey/finish']);
    expect(calls[1][1]).toEqual({ challenge_id: 'ch1', credential: { id: 'cred' } });
    expect(goto).toHaveBeenCalledTimes(1);
    expect(goto).toHaveBeenCalledWith('/');
    expect(session.csrf).toBe('csrf-9');
    expect(m.busy).toBe(false);
  });

  it('cancel_expands_other_ways_and_names_error', async () => {
    const { call } = transport({ '/api/auth/passkey/start': [challenge] });
    const rejection = Object.assign(new Error('cancelled'), { name: 'NotAllowedError' });
    vi.mocked(startAuthentication).mockRejectedValue(rejection);
    const m = createSigninMachine(call);
    expect(m.otherOpen).toBe(false);
    await m.signInWithPasskey();
    expect(m.view).toBe('main');
    expect(m.passkeyError).toBe(rejection);
    expect(m.message).toBeNull();
    expect(m.otherOpen).toBe(true);
    expect(goto).not.toHaveBeenCalled();
  });

  it('server_mismatch_shows_didnt_match', async () => {
    const { call } = transport({ '/api/auth/passkey/start': [challenge], '/api/auth/passkey/finish': [mismatch()] });
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    const m = createSigninMachine(call);
    await m.signInWithPasskey();
    expect(m.message).toBe(en['access.signin.mismatch']);
    expect(m.passkeyError).toBeNull();
    expect(m.view).toBe('main');
  });

  it('password_then_totp_flow', async () => {
    const { call, calls } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['totp', 'recovery'] }],
      '/api/auth/totp': [signedIn]
    });
    const m = createSigninMachine(call);
    m.view = 'pw';
    await m.submitPassword('owner', 'x'.repeat(8));
    expect(m.view).toBe('totp');
    expect(m.direction).toBe('forward');
    await m.submitTotp('123456');
    expect(calls).toEqual([
      ['/api/auth/password', { username: 'owner', password: 'x'.repeat(8) }],
      ['/api/auth/totp', { ticket: 'tk', code: '123456' }]
    ]);
    expect(goto).toHaveBeenCalledWith('/');
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBeNull();
  });

  it('password step without totp goes to the recovery code with the ticket', async () => {
    const { call, calls } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['passkey', 'recovery'] }],
      '/api/auth/recovery': [signedIn]
    });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'x'.repeat(8));
    expect(m.view).toBe('rec');
    expect(m.hasTicket).toBe(true);
    await m.submitRecovery('ABCDE-12345');
    expect(calls[1]).toEqual(['/api/auth/recovery', { ticket: 'tk', code: 'ABCDE-12345' }]);
  });

  it('totp_wrong_shows_tries_left, from the response message', async () => {
    const { call } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['totp'] }],
      '/api/auth/totp': [
        new SigninFailure(401, 'unauthorized', "That didn't match. 3 tries left.", null),
        mismatch()
      ]
    });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'x'.repeat(8));
    await m.submitTotp('000000');
    expect(m.message).toBe("That didn't match. 3 tries left.");
    expect(m.message).toBe(en['access.signin.triesLeft'].replace('{n}', '3'));
    expect(m.view).toBe('totp');
    // Without a count in the message, the plain mismatch copy.
    await m.submitTotp('000001');
    expect(m.message).toBe(en['access.signin.mismatch']);
  });

  it('locked_423_shows_countdown_from_retry_after', async () => {
    vi.useFakeTimers();
    const { call } = transport({ '/api/auth/password': [new SigninFailure(429, 'locked', 'Too many attempts.', 125)] });
    const m = createSigninMachine(call);
    m.view = 'pw';
    await m.submitPassword('owner', 'bad');
    expect(m.view).toBe('lock');
    expect(m.retryAfterS).toBe(125);
    expect(formatClock(m.retryAfterS)).toBe('2:05');
    vi.advanceTimersByTime(5000);
    expect(m.retryAfterS).toBe(120);
    expect(formatClock(m.retryAfterS)).toBe('2:00');
    m.destroy();
    vi.advanceTimersByTime(5000);
    expect(m.retryAfterS).toBe(120);
  });

  it('a 423 with retry_after_s also locks', async () => {
    vi.useFakeTimers();
    const { call } = transport({ '/api/auth/recovery': [new SigninFailure(423, 'locked', '', 900)] });
    const m = createSigninMachine(call);
    await m.submitRecovery('ABCDE-12345', 'owner');
    expect(m.view).toBe('lock');
    expect(formatClock(m.retryAfterS)).toBe('15:00');
    m.destroy();
  });

  it('rate_429_disables_retry_for_retry_after_seconds', async () => {
    vi.useFakeTimers();
    const { call } = transport({ '/api/auth/passkey/start': [new SigninFailure(429, 'rate_limited', 'Slow down.', 3)] });
    const m = createSigninMachine(call);
    await m.signInWithPasskey();
    expect(m.view).toBe('rate');
    expect(m.retryAfterS).toBe(3);
    vi.advanceTimersByTime(2000);
    expect(m.retryAfterS).toBe(1);
    vi.advanceTimersByTime(1000);
    expect(m.retryAfterS).toBe(0);
    m.back();
    expect(m.view).toBe('main');
    expect(m.direction).toBe('back');
  });

  it('recovery_code_signs_in', async () => {
    const { call, calls } = transport({ '/api/auth/recovery': [signedIn] });
    const m = createSigninMachine(call, { next: '/deploy?tab=1' });
    m.view = 'rec';
    expect(m.hasTicket).toBe(false);
    await m.submitRecovery('ABCDE12345', 'owner');
    expect(calls).toEqual([['/api/auth/recovery', { username: 'owner', code: 'ABCDE12345' }]]);
    expect(sessionStorage.getItem('aio.recoveryLeft')).toBe('7');
    expect(goto).toHaveBeenCalledWith('/deploy?tab=1');
  });

  it('a next that goto cannot open falls back to the dashboard', async () => {
    vi.mocked(goto).mockRejectedValueOnce(new Error('Cannot use reserved route')).mockResolvedValueOnce(undefined);
    const { call } = transport({ '/api/auth/recovery': [signedIn] });
    const m = createSigninMachine(call, { next: '/nowhere' });
    await m.submitRecovery('ABCDE12345', 'owner');
    expect(vi.mocked(goto).mock.calls).toEqual([['/nowhere'], ['/']]);
    expect(m.message).toBeNull();
  });

  it('an expired password-step ticket goes back to the password view', async () => {
    const expired = () => new SigninFailure(401, 'ticket_expired', 'Your sign-in timed out. Start again.', null);
    const { call, calls } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['totp', 'recovery'] }, { ticket: 'tk2', methods: ['recovery'] }],
      '/api/auth/totp': [expired()],
      '/api/auth/recovery': [expired(), mismatch()]
    });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'pw');
    await m.submitTotp('123456');
    expect(m.view).toBe('pw');
    expect(m.direction).toBe('back');
    expect(m.hasTicket).toBe(false);
    expect(m.message).toBe(en['access.signin.expired']);
    expect(m.message).toBe('Your sign-in timed out. Start again.');
    // Same on the recovery view after the password step.
    await m.submitPassword('owner', 'pw');
    expect(m.view).toBe('rec');
    await m.submitRecovery('ABCDE12345');
    expect(m.view).toBe('pw');
    expect(m.message).toBe(en['access.signin.expired']);
    // Without a ticket (recovery by username) a 401 is just a mismatch.
    m.view = 'rec';
    await m.submitRecovery('ABCDE12345', 'owner');
    expect(m.view).toBe('rec');
    expect(m.message).toBe(en['access.signin.mismatch']);
    expect(calls.map(([p]) => p)).toContain('/api/auth/recovery');
  });

  it('only the ticket_expired code drops the ticket, whatever a 401 says', async () => {
    const { call } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['totp'] }],
      '/api/auth/totp': [new SigninFailure(401, 'unauthorized', 'Sign in to continue.', null), signedIn]
    });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'pw');
    await m.submitTotp('000000');
    expect(m.view).toBe('totp');
    expect(m.hasTicket).toBe(true);
    expect(m.message).toBe(en['access.signin.mismatch']);
    await m.submitTotp('123456');
    expect(goto).toHaveBeenCalledWith('/');
  });

  it('says "1 try left" for the last try', async () => {
    const { call } = transport({
      '/api/auth/password': [{ ticket: 'tk', methods: ['totp'] }],
      '/api/auth/totp': [new SigninFailure(401, 'unauthorized', "That didn't match. 1 try left.", null)]
    });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'pw');
    await m.submitTotp('000000');
    expect(m.message).toBe(en['access.signin.triesLeftOne']);
  });

  it('a passkey-only account says to use the passkey, on the main view', async () => {
    const { call } = transport({ '/api/auth/password': [{ ticket: 'tk', methods: ['passkey'] }] });
    const m = createSigninMachine(call);
    m.view = 'pw';
    await m.submitPassword('owner', 'pw');
    expect(m.view).toBe('main');
    expect(m.hasTicket).toBe(false);
    expect(m.message).toBe(en['access.signin.passkeyOnly']);
  });

  it('runs no call until ready', async () => {
    const { call, calls } = transport({ '/api/auth/password': [{ ticket: 'tk', methods: ['totp'] }] });
    const m = createSigninMachine(call);
    m.ready = false;
    await m.submitPassword('owner', 'pw');
    await m.signInWithPasskey();
    expect(calls).toEqual([]);
    m.ready = true;
    await m.submitPassword('owner', 'pw');
    expect(m.view).toBe('totp');
  });

  it('a network failure shows the network copy', async () => {
    const { call } = transport({ '/api/auth/password': [new TypeError('Failed to fetch')] });
    const m = createSigninMachine(call);
    await m.submitPassword('owner', 'x');
    expect(m.message).toBe(en['error.network']);
  });

  it('the view setter moves forward and clears the message; reserved views exist', async () => {
    const { call } = transport({ '/api/auth/password': [mismatch()] });
    const m = createSigninMachine(call);
    m.view = 'pw';
    await m.submitPassword('owner', 'x');
    expect(m.message).toBe(en['access.signin.mismatch']);
    for (const v of ['blocked', 'confirm', 'remember', 'viewer'] as const) {
      m.view = v;
      expect(m.view).toBe(v);
    }
    expect(m.message).toBeNull();
  });
});

describe('safeNext', () => {
  const origin = 'https://ops.example.com';
  it.each([
    [null, null],
    ['', null],
    ['/', '/'],
    ['/deploy?x=1#y', '/deploy?x=1#y'],
    ['//evil.example', null],
    ['/\\evil.example', null],
    ['https://evil.example/', null],
    ['https://ops.example.com/x', null],
    ['javascript:alert(1)', null],
    ['/\t/evil.example', null],
    ['deploy', null],
    ['/signin', null],
    ['/signin?next=/x', null],
    ['/.//evil.example', null],
    ['/..//evil.example', null],
    ['/a/..//evil.example', null],
    ['/%2e//evil.example', null]
  ])('%s -> %s', (raw, want) => {
    expect(safeNext(raw, origin)).toBe(want);
  });
});
