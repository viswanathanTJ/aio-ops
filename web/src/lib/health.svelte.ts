import { getHealth, type Health } from '#lib/api/client.ts';

/** Shared server/agent status, refreshed by the layout and by pages that need it. */
export const health = $state<{ value: Health | null; unreachable: boolean }>({
  value: null,
  unreachable: false
});

let inflight: Promise<void> | null = null;

export function loadHealth(): Promise<void> {
  inflight ??= getHealth()
    .then((value) => {
      health.value = value;
      health.unreachable = false;
    })
    .catch(() => {
      health.unreachable = true;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

export function resetHealth(): void {
  health.value = null;
  health.unreachable = false;
  inflight = null;
}
