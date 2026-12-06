import { api, ApiFailure } from '#lib/api/client.ts';
import type { components } from '#lib/api/client.ts';
import { en } from '#lib/i18n/en.ts';

export type SessionInfo = components['schemas']['SessionInfo'];
export type SignedIn = components['schemas']['SignedIn'];

/** The signed-in user (`null` when signed out or not yet loaded) and the CSRF token for writes. */
export const session = $state<{ value: SessionInfo | null; loaded: boolean; csrf: string | null }>({
  value: null,
  loaded: false,
  csrf: null
});

/** Loads `/api/session`; a 401 means signed out. Other failures propagate. */
export async function loadSession(): Promise<void> {
  try {
    const info = await api<SessionInfo>('GET', '/api/session');
    session.value = info;
    session.csrf = info.csrf_token;
  } catch (e) {
    if (!(e instanceof ApiFailure && e.status === 401)) throw e;
    session.value = null;
    session.csrf = null;
  }
  session.loaded = true;
}

/** A sign-in succeeded: keep the new CSRF token and mark the session for reloading. */
export function setSignedIn(s: SignedIn): void {
  session.csrf = s.csrf_token;
  session.value = null;
  session.loaded = false;
}

export function setCsrf(token: string): void {
  session.csrf = token;
}

export function clearSession(): void {
  session.value = null;
  session.loaded = false;
  session.csrf = null;
}

type SudoHandler = () => Promise<void>;
let sudoHandler: SudoHandler | null = null;
let pending: Promise<void> | null = null;

/** The mounted `SudoDialog` registers here. Returns the unregister function. */
export function registerSudoHandler(handler: SudoHandler): () => void {
  sudoHandler = handler;
  return () => {
    if (sudoHandler === handler) sudoHandler = null;
  };
}

/** Asks the user to confirm it's them. Resolves once confirmed; rejects on cancel or with no dialog mounted. */
export function requestSudo(): Promise<void> {
  if (!sudoHandler) return Promise.reject(new Error(en['sudo.unavailable']));
  pending ??= sudoHandler().finally(() => {
    pending = null;
  });
  return pending;
}
