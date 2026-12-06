import { api } from '#lib/api/client.ts';
import type { components } from '#lib/api/client.ts';

type AllowlistView = components['schemas']['AllowlistView'];

const KEY = 'aio.recoveryLeft';

/**
 * What the app shell announces. `recoveryLeft` is set at a recovery-code sign-in and stays until
 * dismissed; `allowlistEmpty` is true once an owner's allowlist has been read and has no entries.
 */
export const banners = $state<{ recoveryLeft: number | null; allowlistEmpty: boolean }>({
  recoveryLeft: null,
  allowlistEmpty: false
});

/** Reads the recovery-codes count the sign-in page left in this tab. */
export function loadRecoveryBanner(): void {
  const raw = sessionStorage.getItem(KEY);
  const n = raw === null ? Number.NaN : Number(raw);
  banners.recoveryLeft = Number.isInteger(n) && n >= 0 ? n : null;
}

export function dismissRecoveryBanner(): void {
  sessionStorage.removeItem(KEY);
  banners.recoveryLeft = null;
}

export function setAllowlistEmpty(empty: boolean): void {
  banners.allowlistEmpty = empty;
}

/** Owners only: asks the server whether the allowlist has any entries. A failure leaves the banner as it was. */
export async function refreshAllowlistBanner(): Promise<void> {
  try {
    const view = await api<AllowlistView>('GET', '/api/allowlist');
    banners.allowlistEmpty = view.entries.length === 0;
  } catch {
    // The banner is advice; never let it break the page.
  }
}
