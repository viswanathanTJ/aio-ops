// Owned by M0d access (contracts §h). Other lanes: do not edit.
/**
 * Called by the API client for every error response whose code is `ip_blocked`, `ip_readonly` or
 * `network_approval_required`, before the error reaches the caller (contracts §l A15). A no-op until
 * M0d; the caller still receives the error either way.
 */
export function handleAccessError(code: string): void {
  void code;
}
