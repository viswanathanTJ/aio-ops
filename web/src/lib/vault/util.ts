/** A short date from an API timestamp, in the reader's locale; the raw text if it doesn't parse. */
export function shortDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

/** Roles that may write values (the server still decides per environment). */
export function canWriteRole(role: string | undefined): boolean {
  return role === 'owner' || role === 'operator';
}
