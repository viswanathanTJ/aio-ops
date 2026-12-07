import { goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { handleAccessError } from '#lib/access/client-hook.ts';
import { clearSession, requestSudo, session } from '#lib/auth/session.svelte.ts';
import type { components } from './schema';
export type { components };

export type Health = components['schemas']['HealthResponse'];
export type HostInfo = components['schemas']['HostInfoResponse'];
export type AgentStatus = components['schemas']['AgentStatus'];

async function request(path: string): Promise<Response> {
  return fetch(path, { headers: { accept: 'application/json' } });
}

/** Error codes the access lane handles (network blocked, read-only or awaiting approval) before the caller sees them. */
const ACCESS_CODES = ['ip_blocked', 'ip_readonly', 'network_approval_required'];

/** Passes an access error code on a plain (non-`api()`) failure to the access lane; the caller's error is unchanged. */
async function signalAccess(res: Response): Promise<void> {
  const { code } = await failureOf(res.clone());
  if (ACCESS_CODES.includes(code)) handleAccessError(code);
}

export async function getHealth(): Promise<Health> {
  const res = await request('/api/health');
  if (!res.ok) {
    await signalAccess(res);
    throw new Error(`GET /api/health failed: ${res.status}`);
  }
  return (await res.json()) as Health;
}

/** Host facts, or `null` when the agent is unavailable (HTTP 503). */
export async function getHost(): Promise<HostInfo | null> {
  const res = await request('/api/host');
  if (res.status === 503) return null;
  if (!res.ok) {
    await signalAccess(res);
    throw new Error(`GET /api/host failed: ${res.status}`);
  }
  return (await res.json()) as HostInfo;
}

/** A non-2xx answer. `code` and `serverMessage` come from the `{ error, message }` body. */
export class ApiFailure extends Error {
  readonly status: number;
  readonly code: string;
  readonly serverMessage: string;
  /** Set when this 401 ended the session (see `call`): the app is already on its way to sign-in. */
  readonly sessionEnded: boolean;

  constructor(status: number, code: string, serverMessage = '', sessionEnded = false) {
    super(`${code} (${status})${serverMessage ? `: ${serverMessage}` : ''}`);
    this.name = 'ApiFailure';
    this.status = status;
    this.code = code;
    this.serverMessage = serverMessage;
    this.sessionEnded = sessionEnded;
  }
}

export interface ApiOptions {
  headers?: Record<string, string>;
  /** Fail on `403 sudo_required` instead of asking the user to confirm and retrying. */
  noSudoRetry?: boolean;
  /** A background poll: sends `X-AIO-Background: 1`, so the server reads the session without keeping it alive. */
  background?: boolean;
}

/** The extra request headers for `opts`. */
function headersOf(opts: ApiOptions): Record<string, string> | undefined {
  if (!opts.background) return opts.headers;
  return { ...opts.headers, 'x-aio-background': '1' };
}

async function send(method: string, path: string, body: unknown, extra?: Record<string, string>): Promise<Response> {
  const headers: Record<string, string> = { accept: 'application/json', ...extra };
  if (method !== 'GET' && session.csrf) headers['x-csrf-token'] = session.csrf;
  const init: RequestInit = { method, headers };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  return fetch(path, init);
}

async function failureOf(res: Response, sessionEnded = false): Promise<ApiFailure> {
  let code = 'unknown';
  let message = '';
  try {
    const parsed = (await res.json()) as { error?: unknown; message?: unknown };
    if (typeof parsed.error === 'string') code = parsed.error;
    if (typeof parsed.message === 'string') message = parsed.message;
  } catch {
    // not JSON: keep the generic code
  }
  return new ApiFailure(res.status, code, message, sessionEnded);
}

/**
 * Paths where a 401 means "that didn't match", not "your session ended": the sign-in and step-up
 * answers, the setup, enrolment and invite flows, and the confirmations of a new credential or
 * password change. Other `/api/auth/` paths (sign-out) are ordinary authenticated calls.
 */
const SIGNIN_PATHS = ['/api/auth/password', '/api/auth/totp', '/api/auth/recovery'];
function answersWith401(path: string): boolean {
  return (
    path === '/api/session' ||
    path.startsWith('/api/auth/sudo/') ||
    path.startsWith('/api/auth/passkey/') ||
    SIGNIN_PATHS.includes(path) ||
    path.startsWith('/api/setup/') ||
    path.startsWith('/api/enrol/') ||
    path.startsWith('/api/invite/') ||
    path === '/api/me/password' ||
    path === '/api/me/passkeys/finish' ||
    path === '/api/me/totp/confirm'
  );
}

/** The server no longer knows this session (signed out elsewhere, expired): leave the app. */
function sessionLost(): void {
  clearSession();
  if (!location.pathname.startsWith('/signin')) void goto(resolve('/(public)/signin'));
}

/**
 * One call with the shared rules: a `403 sudo_required` asks the user to confirm (see `requestSudo`)
 * and retries once (if they cancel, the original failure is thrown), and a 401 clears the session.
 * Resolves to the response only when it is 2xx.
 */
async function call(method: string, path: string, body: unknown, opts: ApiOptions): Promise<Response> {
  const extra = headersOf(opts);
  let res = await send(method, path, body, extra);
  if (res.status === 403 && !opts.noSudoRetry) {
    const failure = await failureOf(res.clone());
    if (failure.code === 'sudo_required') {
      try {
        await requestSudo();
      } catch {
        throw failure;
      }
      res = await send(method, path, body, extra);
    }
  }
  const ended = res.status === 401 && !answersWith401(path);
  if (ended) sessionLost();
  if (!res.ok) {
    const failure = await failureOf(res, ended);
    if (ACCESS_CODES.includes(failure.code)) handleAccessError(failure.code);
    throw failure;
  }
  return res;
}

/** JSON call to the server. Non-GET calls carry the CSRF token; see `call` for sudo and 401. */
export async function api<T>(method: string, path: string, body?: unknown, opts: ApiOptions = {}): Promise<T> {
  const res = await call(method, path, body, opts);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** The `filename` of a `Content-Disposition: attachment` header, or a generic name. */
function filenameOf(res: Response): string {
  const header = res.headers.get('content-disposition') ?? '';
  return /filename="([^"\\]+)"/.exec(header)?.[1] ?? 'download';
}

/**
 * GET a file. Shares `api`'s sudo retry and 401 handling. The body is read whole into a `Blob`,
 * so a download that is cut off yields a short file, not an error.
 */
export async function apiDownload(path: string): Promise<{ blob: Blob; filename: string }> {
  const res = await call('GET', path, undefined, {});
  return { blob: await res.blob(), filename: filenameOf(res) };
}
