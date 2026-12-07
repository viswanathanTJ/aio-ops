import { goto } from '$app/navigation';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '#lib/i18n/en.ts';
import { clearSession, registerSudoHandler, session, setCsrf } from '#lib/auth/session.svelte.ts';
import { handleAccessError } from '#lib/access/client-hook.ts';
import { api, apiDownload, ApiFailure, getHealth, getHost } from './client';
import { errorText } from './errors';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();

function headersOf(call: number): Headers {
  return new Headers(fetchMock.mock.calls[call][1]?.headers);
}

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('#lib/access/client-hook.ts', () => ({ handleAccessError: vi.fn() }));

describe('api client', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    setCsrf('tok-1');
  });
  afterEach(() => vi.unstubAllGlobals());

  it('adds csrf header on POST only', async () => {
    fetchMock.mockImplementation(async () => json(200, { ok: true }));
    await api('GET', '/api/me');
    await api('POST', '/api/auth/logout', { a: 1 });
    expect(headersOf(0).get('x-csrf-token')).toBeNull();
    expect(headersOf(1).get('x-csrf-token')).toBe('tok-1');
    expect(headersOf(1).get('content-type')).toBe('application/json');
    expect(fetchMock.mock.calls[1][1]?.body).toBe('{"a":1}');
  });

  it('sends X-AIO-Background only for background calls', async () => {
    fetchMock.mockImplementation(async () => json(200, { ok: true }));
    await api('GET', '/api/me');
    await api('GET', '/api/me', undefined, { background: true, headers: { 'x-extra': 'y' } });
    await api('GET', '/api/me', undefined, { background: false });
    expect(headersOf(0).get('x-aio-background')).toBeNull();
    expect(headersOf(1).get('x-aio-background')).toBe('1');
    expect(headersOf(1).get('x-extra')).toBe('y');
    expect(headersOf(2).get('x-aio-background')).toBeNull();
  });

  it('resolves undefined on 204', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    await expect(api('POST', '/api/auth/logout')).resolves.toBeUndefined();
  });

  it('sudo_required triggers requestSudo then retries once', async () => {
    fetchMock
      .mockResolvedValueOnce(json(403, { error: 'sudo_required', message: 'Confirm it is you.' }))
      .mockResolvedValueOnce(json(200, { done: true }));
    const unregister = registerSudoHandler(async () => setCsrf('tok-2'));
    await expect(api('POST', '/api/me/password', {})).resolves.toEqual({ done: true });
    unregister();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(headersOf(0).get('x-csrf-token')).toBe('tok-1');
    expect(headersOf(1).get('x-csrf-token')).toBe('tok-2');
  });

  it('does not retry a second sudo_required, nor when noSudoRetry is set', async () => {
    fetchMock.mockImplementation(async () => json(403, { error: 'sudo_required', message: 'x' }));
    const handler = vi.fn(async () => {});
    const unregister = registerSudoHandler(handler);
    await expect(api('POST', '/p')).rejects.toMatchObject({ code: 'sudo_required' });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(handler).toHaveBeenCalledTimes(1);
    fetchMock.mockClear();
    await expect(api('POST', '/p', undefined, { noSudoRetry: true })).rejects.toMatchObject({ status: 403 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    unregister();
  });

  it('surfaces the original failure when the sudo dialog is cancelled or missing', async () => {
    fetchMock.mockImplementation(async () => json(403, { error: 'sudo_required', message: 'x' }));
    await expect(api('POST', '/p')).rejects.toMatchObject({ code: 'sudo_required' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('parses error body into ApiFailure', async () => {
    fetchMock.mockResolvedValue(json(429, { error: 'locked', message: 'Try later.' }));
    const err = await api('POST', '/api/auth/password', {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiFailure);
    expect(err).toMatchObject({ status: 429, code: 'locked', serverMessage: 'Try later.' });
  });

  it('copes with a non-JSON error body', async () => {
    fetchMock.mockResolvedValue(new Response('<html>bad gateway</html>', { status: 502 }));
    const err = (await api('GET', '/api/me').catch((e: unknown) => e)) as ApiFailure;
    expect(err).toBeInstanceOf(ApiFailure);
    expect(err.status).toBe(502);
    expect(err.code).toBe('unknown');
  });
});

describe('session loss', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.mocked(goto).mockReset();
    vi.stubGlobal('fetch', fetchMock);
    session.csrf = 'csrf';
  });

  it('a 401 on an authenticated call clears the session and goes to sign-in', async () => {
    fetchMock.mockResolvedValue(json(401, { error: 'unauthorized', message: 'Sign in to continue.' }));
    await expect(api('GET', '/api/me/sessions')).rejects.toMatchObject({ status: 401 });
    expect(session.csrf).toBeNull();
    expect(goto).toHaveBeenCalledWith('/signin');
  });

  it('a 401 on sign-in, setup, enrolment or credential confirmation is just a failure', async () => {
    fetchMock.mockResolvedValue(json(401, { error: 'unauthorized', message: "That didn't match." }));
    for (const path of ['/api/auth/password', '/api/auth/sudo/finish', '/api/setup/state', '/api/enrol/info', '/api/invite/info', '/api/invite/totp/confirm', '/api/invite/passkey/finish', '/api/session', '/api/me/totp/confirm', '/api/me/passkeys/finish', '/api/me/password']) {
      await expect(api('POST', path)).rejects.toMatchObject({ status: 401 });
    }
    expect(goto).not.toHaveBeenCalled();
    expect(session.csrf).toBe('csrf');
  });
});

/** The failure a call rejects with. */
const rejection = (call: Promise<unknown>) =>
  call.then(
    () => {
      throw new Error('the call resolved');
    },
    (e: unknown) => e as ApiFailure
  );

describe('401 scope', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.mocked(goto).mockReset();
    vi.stubGlobal('fetch', fetchMock);
    session.csrf = 'csrf';
  });

  it('sudo 401 exclusion is limited to /api/auth/sudo/ and sign-in paths', async () => {
    fetchMock.mockImplementation(async () => json(401, { error: 'unauthorized', message: 'x' }));
    for (const path of ['/api/auth/sudo/start', '/api/auth/sudo/finish', '/api/auth/passkey/start', '/api/auth/passkey/finish', '/api/auth/password', '/api/auth/totp', '/api/auth/recovery']) {
      await expect(api('POST', path)).rejects.toMatchObject({ status: 401, sessionEnded: false });
    }
    expect(goto).not.toHaveBeenCalled();
    expect(session.csrf).toBe('csrf');
    // Anything else under /api/auth/ is an authenticated call: a 401 there ends the session.
    await expect(api('POST', '/api/auth/logout')).rejects.toMatchObject({ status: 401, sessionEnded: true });
    expect(session.csrf).toBeNull();
    expect(goto).toHaveBeenCalledWith('/signin');
  });

  it('an account-page 401 routes to sign-in without the mismatch copy', async () => {
    fetchMock.mockImplementation(async () => json(401, { error: 'unauthorized', message: 'Sign in to continue.' }));
    const failure = await rejection(api('DELETE', '/api/me/passkeys/p1'));
    expect(goto).toHaveBeenCalledWith('/signin');
    expect(errorText(failure, 'signin')).toBe(en['error.unauthorized']);
    expect(errorText(failure, 'signin')).not.toBe(en['error.mismatch']);
    // A wrong password on the confirmation endpoint still reads as a mismatch.
    const wrong = await rejection(api('POST', '/api/me/password'));
    expect(errorText(wrong, 'signin')).toBe(en['error.mismatch']);
  });
});

describe('errorText', () => {
  const f = (code: string, serverMessage = 'server words') => new ApiFailure(400, code, serverMessage);

  it('maps codes to en.ts and falls back for validation', () => {
    expect(errorText(f('unauthorized'), 'signin')).toBe(en['error.mismatch']);
    expect(errorText(f('unauthorized'))).toBe(en['error.unauthorized']);
    expect(errorText(f('locked'))).toBe(en['error.locked']);
    expect(errorText(f('rate_limited'))).toBe(en['error.rateLimited']);
    expect(errorText(f('ip_blocked'))).toBe(en['error.ipBlocked']);
    expect(errorText(f('sudo_required'))).toBe(en['error.sudoRequired']);
    expect(errorText(f('forbidden'))).toBe(en['error.forbidden']);
    expect(errorText(f('internal'))).toBe(en['error.internal']);
    expect(errorText(f('validation'))).toBe('server words');
    expect(errorText(f('conflict'))).toBe('server words');
    expect(errorText(f('validation', ''))).toBe(en['error.internal']);
    expect(errorText(f('something_new'))).toBe(en['error.internal']);
  });
});

describe('session csrf', () => {
  it('starts empty after clearSession', () => {
    clearSession();
    expect(session.csrf).toBeNull();
    expect(session.value).toBeNull();
  });
});

describe('fixed copy', () => {
  it('matches the spec wording verbatim', () => {
    expect(en['error.locked']).toBe('Too many attempts. Try again in 15 minutes.');
    expect(en['error.ipBlocked']).toBe("Access from this network isn't allowed.");
    expect(en['error.mismatch']).toBe("That didn't match. Try again.");
  });

  it('apiDownload retries after sudo and parses filename', async () => {
    fetchMock
      .mockResolvedValueOnce(json(403, { error: 'sudo_required', message: 'x' }))
      .mockResolvedValueOnce(
        new Response('a,b\r\n', {
          status: 200,
          headers: { 'content-disposition': 'attachment; filename="aio-ops-audit-20261206T100000Z.csv"' }
        })
      );
    const unregister = registerSudoHandler(async () => setCsrf('tok-2'));
    const { blob, filename } = await apiDownload('/api/audit/export?format=csv');
    unregister();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(filename).toBe('aio-ops-audit-20261206T100000Z.csv');
    expect(await blob.text()).toBe('a,b\r\n');
  });

  it('apiDownload falls back to a generic name and fails like api', async () => {
    fetchMock.mockResolvedValueOnce(new Response('x', { status: 200 }));
    await expect(apiDownload('/api/audit/export?format=json')).resolves.toMatchObject({ filename: 'download' });
    fetchMock.mockResolvedValueOnce(json(400, { error: 'validation', message: 'bad' }));
    await expect(apiDownload('/api/audit/export')).rejects.toMatchObject({ code: 'validation' });
  });
});

describe('access error hook', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    vi.mocked(handleAccessError).mockClear();
    clearSession();
    setCsrf('tok-1');
  });
  afterEach(() => vi.unstubAllGlobals());

  for (const code of ['ip_blocked', 'ip_readonly', 'network_approval_required']) {
    it(`calls handleAccessError once for ${code}, then rejects with the same failure`, async () => {
      fetchMock.mockResolvedValue(json(403, { error: code, message: 'm' }));
      const err = await api('POST', '/api/me/password', {}).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ApiFailure);
      expect((err as ApiFailure).code).toBe(code);
      expect(vi.mocked(handleAccessError).mock.calls).toEqual([[code]]);
    });
  }

  it('also covers downloads', async () => {
    fetchMock.mockResolvedValue(json(403, { error: 'ip_blocked', message: 'm' }));
    await expect(apiDownload('/api/audit/export')).rejects.toBeInstanceOf(ApiFailure);
    expect(vi.mocked(handleAccessError).mock.calls).toEqual([['ip_blocked']]);
  });

  it('also covers the host and health reads, whose errors stay unchanged', async () => {
    fetchMock
      .mockResolvedValueOnce(json(403, { error: 'ip_readonly', message: 'm' }))
      .mockResolvedValueOnce(json(403, { error: 'network_approval_required', message: 'm' }))
      .mockResolvedValueOnce(json(500, { error: 'internal', message: 'm' }));
    await expect(getHost()).rejects.toThrow('GET /api/host failed: 403');
    await expect(getHealth()).rejects.toThrow('GET /api/health failed: 403');
    await expect(getHost()).rejects.toThrow('GET /api/host failed: 500');
    expect(vi.mocked(handleAccessError).mock.calls).toEqual([['ip_readonly'], ['network_approval_required']]);
  });

  it('is not called for other failures or successes', async () => {
    fetchMock
      .mockResolvedValueOnce(json(403, { error: 'sudo_required', message: 'm' }))
      .mockResolvedValueOnce(json(403, { error: 'forbidden', message: 'm' }))
      .mockResolvedValueOnce(json(500, { error: 'internal', message: 'm' }))
      .mockResolvedValueOnce(new Response('nope', { status: 502 }))
      .mockResolvedValueOnce(json(200, { ok: true }));
    await expect(api('POST', '/api/me/password', {}, { noSudoRetry: true })).rejects.toBeInstanceOf(ApiFailure);
    await expect(api('GET', '/api/me')).rejects.toBeInstanceOf(ApiFailure);
    await expect(api('GET', '/api/me')).rejects.toBeInstanceOf(ApiFailure);
    await expect(api('GET', '/api/me')).rejects.toBeInstanceOf(ApiFailure);
    await expect(api('GET', '/api/me')).resolves.toEqual({ ok: true });
    expect(handleAccessError).not.toHaveBeenCalled();
  });
});
