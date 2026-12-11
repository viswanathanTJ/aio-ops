import { ApiFailure } from '#lib/api/client.ts';
import { t } from '#lib/i18n/en.ts';

/** What the one `SecretsDialog` shows. `withSudo` asks for the combined secrets and sudo assertion. */
export const secretsStep = $state({ open: false, withSudo: false });

type Waiter = { promise: Promise<void>; resolve: () => void; reject: (e: Error) => void };
let waiter: Waiter | null = null;
let mounted = 0;

/** The mounted `SecretsDialog` registers here. Returns the unregister function. */
export function registerSecretsDialog(): () => void {
  mounted += 1;
  return () => {
    mounted -= 1;
  };
}

function ask(withSudo: boolean): Promise<void> {
  if (mounted === 0) return Promise.reject(new Error(t('vault.stepup.cancel')));
  // A second request joins the open dialog; sudo is only ever added to it.
  secretsStep.withSudo ||= withSudo;
  if (waiter) return waiter.promise;
  let resolve!: () => void;
  let reject!: (e: Error) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  waiter = { promise, resolve, reject };
  secretsStep.open = true;
  return promise;
}

function close(): Waiter | null {
  const w = waiter;
  waiter = null;
  secretsStep.open = false;
  secretsStep.withSudo = false;
  return w;
}

/** The dialog got its passkey assertion: the windows are open. */
export function finishSecrets(): void {
  close()?.resolve();
}

/** The dialog was closed without a grant. */
export function cancelSecrets(): void {
  close()?.reject(new Error(t('vault.stepup.cancel')));
}

/**
 * Runs `fn`. When the server asks for a step-up (`secrets_required`, or `sudo_required`), asks the
 * user for their passkey once and runs `fn` again, once. A cancel rethrows the original failure.
 * `fn` must call the API with `noSudoRetry` (see `vaultCall`) so sudo is answered here, not by the
 * sudo dialog. `{ sudo: true }` asks for the combined assertion up front.
 *
 * Routes that need sudo as well as the secrets window (the recovery kit, a revealable key) must pass
 * `{ sudo: true }`: the server answers `secrets_required` before `sudo_required`, so without it the
 * user would be asked twice.
 */
export async function withSecrets<T>(fn: () => Promise<T>, opts: { sudo?: boolean } = {}): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (!(e instanceof ApiFailure) || (e.code !== 'secrets_required' && e.code !== 'sudo_required')) throw e;
    try {
      await ask(e.code === 'sudo_required' || opts.sudo === true);
    } catch {
      throw e;
    }
    return await fn();
  }
}
