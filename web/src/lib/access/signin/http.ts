import { handleAccessError } from '#lib/access/client-hook.ts';
import { ApiFailure } from '#lib/api/client.ts';
import { session } from '#lib/auth/session.svelte.ts';

/** Error codes the access lane handles before the caller sees them (as `api()` does). */
const ACCESS_CODES = ['ip_blocked', 'ip_readonly', 'network_approval_required'];

/** A failed sign-in call. Adds the wait the server asked for (`Retry-After`, or a body `retry_after_s`). */
export class SigninFailure extends ApiFailure {
  readonly retryAfterS: number | null;

  constructor(status: number, code: string, serverMessage: string, retryAfterS: number | null) {
    super(status, code, serverMessage);
    this.retryAfterS = retryAfterS;
  }
}

function seconds(v: unknown): number | null {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? Math.ceil(n) : null;
}

/**
 * POST to a sign-in endpoint. Same request as `api()` (JSON, CSRF token when a session has one), but
 * a failure keeps the `Retry-After` wait, which the frozen `api()` drops and the lockout and rate
 * views count down from. These endpoints answer 401 for "that didn't match", never for an ended session.
 */
export async function signinPost<T>(path: string, body: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/json' };
  if (session.csrf) headers['x-csrf-token'] = session.csrf;
  const res = await fetch(path, { method: 'POST', headers, body: JSON.stringify(body) });
  if (res.ok) return (res.status === 204 ? undefined : await res.json()) as T;
  let code = 'unknown';
  let message = '';
  let bodyWait: number | null = null;
  try {
    const parsed = (await res.json()) as { error?: unknown; message?: unknown; retry_after_s?: unknown };
    if (typeof parsed.error === 'string') code = parsed.error;
    if (typeof parsed.message === 'string') message = parsed.message;
    bodyWait = seconds(parsed.retry_after_s);
  } catch {
    // not JSON: keep the generic code
  }
  if (ACCESS_CODES.includes(code)) handleAccessError(code);
  throw new SigninFailure(res.status, code, message, bodyWait ?? seconds(res.headers.get('retry-after')));
}
