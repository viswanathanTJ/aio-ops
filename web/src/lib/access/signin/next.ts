/**
 * The `?next=` target, only when it is a path on this origin (never `//host`, `/\host`, a scheme or
 * the sign-in page itself). Returns the normalised path, or null to fall back to the dashboard.
 */
export function safeNext(raw: string | null | undefined, origin: string): string | null {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return null;
  let url: URL;
  try {
    url = new URL(raw, origin);
  } catch {
    return null;
  }
  if (url.origin !== origin) return null;
  // Dot segments normalise away: `/.//host` and `/a/..//host` come out as `//host`.
  if (url.pathname.startsWith('//') || url.pathname.startsWith('/\\')) return null;
  if (url.pathname === '/signin' || url.pathname.startsWith('/signin/')) return null;
  return url.pathname + url.search + url.hash;
}
