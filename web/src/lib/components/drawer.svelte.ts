// Mobile navigation drawer state (≤ 900px) and its swipe-to-close gesture.
// The drawer is NavRail's panel; the hamburger lives in NavRail's <nav> (ruling R1).
import type { ActionReturn } from 'svelte/action';

const state = $state({ open: false });

export const drawer = {
  get open() {
    return state.open;
  },
  show() {
    state.open = true;
  },
  hide() {
    state.open = false;
  },
  toggle() {
    state.open = !state.open;
  }
};

/** Leftward drag distance (px) that closes the drawer. */
const SWIPE_MIN = 60;

/** Closes the drawer after a mostly horizontal drag of more than 60px to the left.
 *  `onClose` runs instead of `drawer.hide()` when given (NavRail uses it to return focus).
 *  Touch uses touchstart/touchend (pointer events get cancelled when the panel scrolls);
 *  mouse and pen use pointer events. It never writes `node.style` (no drag-follow). */
export function swipeToClose(node: HTMLElement, onClose?: () => void): ActionReturn<(() => void) | undefined> {
  let close = onClose ?? (() => drawer.hide());
  let x0: number | null = null;
  let y0 = 0;

  const start = (x: number, y: number) => {
    x0 = drawer.open ? x : null;
    y0 = y;
  };
  const end = (x: number, y: number) => {
    if (x0 === null) return;
    const dx = x - x0;
    const dy = y - y0;
    x0 = null;
    if (dx < -SWIPE_MIN && Math.abs(dy) < Math.abs(dx) / 2) close();
  };

  const touchstart = (e: TouchEvent) => {
    const p = e.touches[0];
    if (p) start(p.clientX, p.clientY);
  };
  const touchend = (e: TouchEvent) => {
    const p = e.changedTouches[0];
    if (p) end(p.clientX, p.clientY);
  };
  const pointerdown = (e: PointerEvent) => {
    if (e.pointerType !== 'touch') start(e.clientX, e.clientY);
  };
  const pointerup = (e: PointerEvent) => {
    if (e.pointerType !== 'touch') end(e.clientX, e.clientY);
  };
  const cancel = () => {
    x0 = null;
  };

  node.addEventListener('touchstart', touchstart, { passive: true });
  node.addEventListener('touchend', touchend, { passive: true });
  node.addEventListener('touchcancel', cancel, { passive: true });
  node.addEventListener('pointerdown', pointerdown);
  node.addEventListener('pointerup', pointerup);
  node.addEventListener('pointercancel', cancel);
  return {
    update(next) {
      close = next ?? (() => drawer.hide());
    },
    destroy() {
      node.removeEventListener('touchstart', touchstart);
      node.removeEventListener('touchend', touchend);
      node.removeEventListener('touchcancel', cancel);
      node.removeEventListener('pointerdown', pointerdown);
      node.removeEventListener('pointerup', pointerup);
      node.removeEventListener('pointercancel', cancel);
    }
  };
}
