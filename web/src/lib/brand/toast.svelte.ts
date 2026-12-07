export type ToastAction = { label: string; run: () => void };
export type ToastState = {
  id: number;
  msg: string;
  action?: ToastAction;
  open: boolean;
} | null;

export const toasts = $state<{ current: ToastState }>({ current: null });

let seq = 0;
let hideTimer: ReturnType<typeof setTimeout> | undefined;
let clearTimer: ReturnType<typeof setTimeout> | undefined;

/** Matches --dur-2 so the leave transition finishes before the content goes. */
const LEAVE_MS = 200;

export function hideToast(): void {
  clearTimeout(hideTimer);
  const cur = toasts.current;
  if (!cur) return;
  cur.open = false;
  const id = cur.id;
  clearTimeout(clearTimer);
  clearTimer = setTimeout(() => {
    if (toasts.current?.id === id) toasts.current = null;
  }, LEAVE_MS);
}

export function toast(msg: string, action?: ToastAction): void {
  clearTimeout(hideTimer);
  clearTimeout(clearTimer);
  toasts.current = { id: ++seq, msg, action, open: true };
  hideTimer = setTimeout(hideToast, action ? 8000 : 4000);
}
