/**
 * Background live polling for observe pages.
 *
 * Runs `tick` at once, then every `intervalMs` while the document is visible. Hidden tabs do not
 * poll; on return to visible it ticks once and resumes. With no pointer, key, wheel or touch input
 * for `idleMs` it pauses (`paused = true`) and stays paused, even across visibility changes, until
 * `resume()`. A tick that is still running when the next one is due is skipped, and a failing tick
 * is swallowed, as is one that throws synchronously (callers render their own error state). Callers pass `{ background: true }` to the
 * api functions inside `tick`, so polling never extends the session.
 */

export interface Live {
  readonly paused: boolean;
  resume(): void;
  stop(): void;
}

export interface LiveOptions {
  /** Default 10 000 ms. */
  intervalMs?: number;
  /** Default 900 000 ms (15 min). */
  idleMs?: number;
  win?: Window;
  doc?: Document;
}

/** A tick still pending after this long no longer blocks the next one. */
const TICK_TIMEOUT_MS = 20_000;
const ACTIVITY = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const;

export function createLive(tick: () => Promise<void>, opts: LiveOptions = {}): Live {
  const intervalMs = opts.intervalMs ?? 10_000;
  const idleMs = opts.idleMs ?? 900_000;
  const win = opts.win ?? window;
  const doc = opts.doc ?? document;

  let paused = $state(false);
  let stopped = false;
  let inflight = false;
  let timer: ReturnType<typeof setInterval> | undefined;
  let idleTimer: ReturnType<typeof setTimeout> | undefined;

  const visible = () => doc.visibilityState === 'visible';

  function run(): void {
    if (inflight || stopped) return;
    inflight = true;
    // A tick that throws synchronously or returns a non-promise must not leave `inflight` stuck.
    let result: unknown;
    try {
      result = tick();
    } catch {
      inflight = false;
      return;
    }
    // Race the tick against a timeout so a hung request cannot stop polling for good.
    let done = false;
    const clear = () => {
      if (done) return;
      done = true;
      clearTimeout(guard);
      inflight = false;
    };
    const guard = setTimeout(clear, TICK_TIMEOUT_MS);
    Promise.resolve(result).catch(() => {}).finally(clear);
  }

  function startTicking(): void {
    run();
    timer ??= setInterval(run, intervalMs);
  }

  function stopTicking(): void {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  }

  function armIdle(): void {
    if (idleTimer !== undefined) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      idleTimer = undefined;
      paused = true;
      stopTicking();
    }, idleMs);
  }

  function onActivity(): void {
    if (!paused && !stopped) armIdle();
  }

  function onVisibility(): void {
    if (stopped || paused) return;
    if (visible()) startTicking();
    else stopTicking();
  }

  doc.addEventListener('visibilitychange', onVisibility);
  for (const type of ACTIVITY) win.addEventListener(type, onActivity, { passive: true });
  armIdle();
  if (visible()) startTicking();

  return {
    get paused() {
      return paused;
    },
    resume() {
      if (stopped) return;
      paused = false;
      armIdle();
      if (visible()) startTicking();
    },
    stop() {
      stopped = true;
      stopTicking();
      if (idleTimer !== undefined) clearTimeout(idleTimer);
      idleTimer = undefined;
      doc.removeEventListener('visibilitychange', onVisibility);
      for (const type of ACTIVITY) win.removeEventListener(type, onActivity);
    }
  };
}
