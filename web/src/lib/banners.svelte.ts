const KEY = 'aio.recoveryLeft';

/**
 * What the app shell announces. `recoveryLeft` is set at a recovery-code sign-in and stays until
 * dismissed. (The M0 "allowlist empty" banner is gone: the IP layer is off by default, spec 5.4.)
 */
export const banners = $state<{ recoveryLeft: number | null }>({
  recoveryLeft: null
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
