import { describe, expect, it } from 'vitest';
import { leaveGuard } from './leave-guard.ts';

function unload(): BeforeUnloadEvent {
  const event = new Event('beforeunload', { cancelable: true }) as BeforeUnloadEvent;
  window.dispatchEvent(event);
  return event;
}

describe('leaveGuard', () => {
  it('asks the browser to confirm only while active', () => {
    let active = false;
    const remove = leaveGuard(() => active);
    expect(unload().defaultPrevented).toBe(false);
    active = true;
    expect(unload().defaultPrevented).toBe(true);
    remove();
  });

  it('stops warning once removed', () => {
    const remove = leaveGuard(() => true);
    remove();
    expect(unload().defaultPrevented).toBe(false);
  });
});
