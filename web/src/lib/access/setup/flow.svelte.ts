import type { components } from '#lib/api/client.ts';

type SetupState = components['schemas']['SetupStateResponse'];

export type SetupStep = 'welcome' | 'acct' | 'pk' | 'rec' | 'done';

const ORDER: readonly SetupStep[] = ['welcome', 'acct', 'pk', 'rec', 'done'];
/** The three numbered screens; Welcome and Done carry no progress bar. */
const COUNTED: readonly SetupStep[] = ['acct', 'pk', 'rec'];

/**
 * Which setup screen shows, and which way the last move went. Holds no data and calls no API:
 * the page owns those and moves the flow with `next`, `back` and `resumeFrom`.
 */
export function createSetupFlow() {
  let step = $state<SetupStep>('welcome');
  let direction = $state<'forward' | 'back'>('forward');

  const progress = $derived.by(() => {
    const i = COUNTED.indexOf(step);
    return i < 0 ? null : { value: i + 1, max: COUNTED.length };
  });

  return {
    get step() {
      return step;
    },
    get direction() {
      return direction;
    },
    get progress() {
      return progress;
    },
    /** Jumps to the first incomplete screen of Account, Passkey and Recovery (Recovery holds Finish). */
    resumeFrom(s: SetupState) {
      direction = 'forward';
      if (!s.owner) step = 'acct';
      else if (s.passkeys.length === 0) step = 'pk';
      else step = 'rec';
    },
    next() {
      direction = 'forward';
      step = ORDER[Math.min(ORDER.indexOf(step) + 1, ORDER.length - 1)];
    },
    back() {
      direction = 'back';
      step = ORDER[Math.max(ORDER.indexOf(step) - 1, 0)];
    }
  };
}

export type SetupFlow = ReturnType<typeof createSetupFlow>;
