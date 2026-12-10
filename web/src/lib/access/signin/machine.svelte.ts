import { goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { ApiFailure, type components } from '#lib/api/client.ts';
import { errorText } from '#lib/api/errors.ts';
import { setSignedIn, type SignedIn } from '#lib/auth/session.svelte.ts';
import { usePasskey } from '#lib/auth/webauthn.ts';
import { t } from '#lib/i18n/en.ts';
import { SigninFailure, signinPost } from './http.ts';

type PasswordStep = components['schemas']['PasswordStep'];
type PasskeyChallenge = components['schemas']['PasskeySigninChallenge'];

/**
 * The sign-in views. `blocked`, `confirm`, `remember` and `viewer` are reserved for the IP layer
 * (M0d-3): defined here and reachable through the `view` setter, rendered there.
 */
export type SigninView = 'main' | 'pw' | 'totp' | 'rec' | 'lock' | 'rate' | 'blocked' | 'confirm' | 'remember' | 'viewer';

/** POSTs `body` to a sign-in endpoint and resolves to its JSON (see `signinPost`). */
export type SigninCall = <T>(path: string, body: unknown) => Promise<T>;

/** Waits when the server names none: the lockout length and a short pause. */
const LOCK_DEFAULT_S = 900;
const RATE_DEFAULT_S = 60;

/** `m:ss` for a countdown. */
export function formatClock(s: number): string {
  const n = Math.max(0, Math.round(s));
  return `${Math.floor(n / 60)}:${String(n % 60).padStart(2, '0')}`;
}

/** The browser rejected the passkey ceremony; `cause` is its error. */
class PasskeyRejected extends Error {
  constructor(readonly reason: unknown) {
    super('passkey ceremony rejected');
  }
}

/** "That didn't match. {n} tries left." when the server's message carries a count, else the plain copy. */
function totpMismatch(message: string): string {
  const n = /(\d+)\s+tr(?:y|ies)\s+left/i.exec(message)?.[1];
  if (!n) return t('access.signin.mismatch');
  return Number(n) === 1 ? t('access.signin.triesLeftOne') : t('access.signin.triesLeft', { n });
}

/**
 * After signing in (or on finding a live session): `next` (a same-origin path checked by `safeNext`)
 * when it routes, else the dashboard.
 */
export async function goOn(next: string | null | undefined): Promise<void> {
  // resolve() takes route ids only, so `next` goes to goto() as it is.
  if (next) {
    try {
      // eslint-disable-next-line svelte/no-navigation-without-resolve
      await goto(next);
      return;
    } catch {
      // An unknown route or an outside URL: the session is live, so go home instead.
    }
  }
  await goto(resolve('/(app)'));
}

/**
 * The sign-in state machine: which view shows, which way the last move went, the busy flag and the
 * message, and the countdown for lockout and rate limiting. A successful sign-in stores the session
 * and goes to `opts.next` (already checked by the page) or the dashboard. Call `destroy` on unmount.
 */
export function createSigninMachine(call: SigninCall = signinPost, opts: { next?: string | null } = {}) {
  let view = $state<SigninView>('main');
  let direction = $state<'forward' | 'back'>('forward');
  let busy = $state(false);
  let message = $state<string | null>(null);
  let passkeyError = $state<unknown>(null);
  let otherOpen = $state(false);
  let retryAfterS = $state(0);
  let ticket = $state<string | null>(null);
  // While false no call runs: the page holds it false until the session (and with it any CSRF
  // token) has loaded.
  let ready = $state(true);
  // Plain, not state: set before the first await, so a second click in the same frame sees it.
  let inFlight = false;
  let timer: ReturnType<typeof setInterval> | undefined;

  function stopTimer() {
    clearInterval(timer);
    timer = undefined;
  }

  function show(next: SigninView, dir: 'forward' | 'back' = 'forward') {
    stopTimer();
    direction = dir;
    view = next;
    message = null;
    passkeyError = null;
  }

  /** Counts down from `s` against a deadline, so a throttled background tab still ends on time. */
  function countdown(s: number) {
    stopTimer();
    retryAfterS = s;
    const deadline = Date.now() + s * 1000;
    timer = setInterval(() => {
      retryAfterS = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      if (retryAfterS === 0) stopTimer();
    }, 1000);
  }

  function fail(e: unknown, context: 'passkey' | 'pw' | 'totp' | 'rec') {
    if (e instanceof PasskeyRejected) {
      passkeyError = e.reason;
      otherOpen = true;
      return;
    }
    if (!(e instanceof ApiFailure)) {
      message = t('error.network');
      return;
    }
    const wait = e instanceof SigninFailure ? e.retryAfterS : null;
    if (e.code === 'locked' || e.status === 423) {
      show('lock');
      countdown(wait ?? LOCK_DEFAULT_S);
    } else if (e.code === 'rate_limited' || e.status === 429) {
      show('rate');
      countdown(wait ?? RATE_DEFAULT_S);
    } else if (e.code === 'ticket_expired') {
      // The password-step ticket ran out (or was used): the password has to be entered again (C2).
      ticket = null;
      show('pw', 'back');
      message = t('access.signin.expired');
    } else if (e.status === 401 && !e.sessionEnded) {
      message = context === 'totp' ? totpMismatch(e.serverMessage) : t('access.signin.mismatch');
    } else {
      message = errorText(e, 'signin');
    }
  }

  /** Runs one sign-in call: busy throughout, and never two at once. */
  async function run(context: 'passkey' | 'pw' | 'totp' | 'rec', action: () => Promise<void>) {
    if (inFlight || !ready) return;
    inFlight = true;
    busy = true;
    message = null;
    passkeyError = null;
    try {
      await action();
    } catch (e) {
      fail(e, context);
    } finally {
      inFlight = false;
      busy = false;
    }
  }

  async function done(signedIn: SignedIn, viaRecovery = false) {
    setSignedIn(signedIn);
    if (viaRecovery) sessionStorage.setItem('aio.recoveryLeft', String(signedIn.recovery_codes_left));
    await goOn(opts.next);
  }

  return {
    get view() {
      return view;
    },
    /** Moves forward to `v` (the reserved views included). */
    set view(v: SigninView) {
      show(v);
    },
    get direction() {
      return direction;
    },
    get busy() {
      return busy;
    },
    /** Whether the session has loaded, so the sign-in actions may run (set by the page). */
    get ready() {
      return ready;
    },
    set ready(v: boolean) {
      ready = v;
    },
    get message() {
      return message;
    },
    /** The browser's rejection of the last passkey ceremony, for `PasskeyError`. */
    get passkeyError() {
      return passkeyError;
    },
    get otherOpen() {
      return otherOpen;
    },
    set otherOpen(v: boolean) {
      otherOpen = v;
    },
    /** Seconds left on the lockout or rate-limit countdown. */
    get retryAfterS() {
      return retryAfterS;
    },
    /** The password step passed: the recovery view needs no username. */
    get hasTicket() {
      return ticket !== null;
    },
    /** Back to the main view; drops a password-step ticket. */
    back() {
      ticket = null;
      show('main', 'back');
    },
    signInWithPasskey() {
      return run('passkey', async () => {
        const start = await call<PasskeyChallenge>('/api/auth/passkey/start', {});
        let credential: unknown;
        try {
          credential = await usePasskey(start.options);
        } catch (e) {
          throw new PasskeyRejected(e);
        }
        await done(await call<SignedIn>('/api/auth/passkey/finish', { challenge_id: start.challenge_id, credential }));
      });
    },
    submitPassword(username: string, password: string) {
      return run('pw', async () => {
        const res = await call<PasswordStep>('/api/auth/password', { username, password });
        ticket = res.ticket;
        if (res.methods.includes('totp')) show('totp');
        else if (res.methods.includes('recovery')) show('rec');
        else {
          // Only a passkey finishes this account: say so on the main view, which offers it.
          ticket = null;
          show('main', 'back');
          message = t('access.signin.passkeyOnly');
        }
      });
    },
    submitTotp(code: string) {
      return run('totp', async () => {
        await done(await call<SignedIn>('/api/auth/totp', { ticket, code }));
      });
    },
    /** With a password-step ticket the code alone; otherwise `username` names the account. */
    submitRecovery(code: string, username?: string) {
      return run('rec', async () => {
        const body = ticket ? { ticket, code } : { username, code };
        await done(await call<SignedIn>('/api/auth/recovery', body), true);
      });
    },
    destroy() {
      stopTimer();
    }
  };
}

export type SigninMachine = ReturnType<typeof createSigninMachine>;
