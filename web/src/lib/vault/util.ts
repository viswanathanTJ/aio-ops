/** A short date from an API timestamp, in the reader's locale; the raw text if it doesn't parse. */
export function shortDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

/**
 * Restoring a version of one layer, as the server's per-layer write check: an Owner anywhere; an
 * Operator only a secret's environment in `operatorEnvs` (never `shared`); a plain key is owner-only.
 */
export function mayRestore(
  role: string | undefined,
  kind: 'secret' | 'plain',
  layer: string,
  operatorEnvs: string[],
  ready: boolean
): boolean {
  if (!ready) return false;
  if (role === 'owner') return true;
  return role === 'operator' && kind === 'secret' && layer !== 'shared' && operatorEnvs.includes(layer);
}

/** Roles that may write values (the server still decides per environment). */
export function canWriteRole(role: string | undefined): boolean {
  return role === 'owner' || role === 'operator';
}
