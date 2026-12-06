/**
 * Warns before the tab closes or reloads while `active()` is true: for pages that show something
 * only once, such as recovery codes. Returns the function that removes the guard. Used by the
 * invite and enrolment pages.
 */
export function leaveGuard(active: () => boolean): () => void {
  const handler = (event: BeforeUnloadEvent) => {
    if (!active()) return;
    event.preventDefault();
    // Older browsers only warn when `returnValue` is set.
    event.returnValue = '';
  };
  window.addEventListener('beforeunload', handler);
  return () => window.removeEventListener('beforeunload', handler);
}
