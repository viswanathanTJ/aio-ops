import { describe, expect, it } from 'vitest';
import type { components } from '#lib/api/client.ts';
import { createSetupFlow } from './flow.svelte.ts';

type SetupState = components['schemas']['SetupStateResponse'];

const owner = { username: 'owner', display_name: 'Owner', email: null };
const passkey = { id: 'p1', name: 'Passkey', created_at: '2026-12-06T00:00:00Z', last_used_at: null };
const fresh: SetupState = {
  owner: null,
  passkeys: [],
  recovery_generated: false,
  recovery_acknowledged: false,
  kit_downloaded: false,
  client_ip: '203.0.113.5',
  client_ip_is_proxy: false,
  can_finish: false
};

describe('setup flow', () => {
  it('resume_skips_completed_steps', () => {
    const flow = createSetupFlow();
    expect(flow.step).toBe('welcome');
    flow.resumeFrom({ ...fresh, owner, passkeys: [passkey] });
    expect(flow.step).toBe('rec');
    expect(flow.direction).toBe('forward');

    flow.resumeFrom({ ...fresh, owner });
    expect(flow.step).toBe('pk');
    flow.resumeFrom(fresh);
    expect(flow.step).toBe('acct');
    // Everything saved but not finished: the recovery screen holds Finish.
    flow.resumeFrom({ ...fresh, owner, passkeys: [passkey], recovery_generated: true, recovery_acknowledged: true, kit_downloaded: true, can_finish: true });
    expect(flow.step).toBe('rec');
  });

  it('progress_is_n_of_3_only_on_middle_steps', () => {
    const flow = createSetupFlow();
    const seen: [string, unknown][] = [];
    for (;;) {
      seen.push([flow.step, flow.progress]);
      if (flow.step === 'done') break;
      flow.next();
    }
    expect(seen).toEqual([
      ['welcome', null],
      ['acct', { value: 1, max: 3 }],
      ['pk', { value: 2, max: 3 }],
      ['rec', { value: 3, max: 3 }],
      ['done', null]
    ]);
  });

  it('direction follows next and back', () => {
    const flow = createSetupFlow();
    flow.next();
    expect([flow.step, flow.direction]).toEqual(['acct', 'forward']);
    flow.next();
    flow.back();
    expect([flow.step, flow.direction]).toEqual(['acct', 'back']);
    flow.back();
    expect(flow.step).toBe('welcome');
    flow.back();
    expect(flow.step).toBe('welcome');
    flow.next();
    expect(flow.direction).toBe('forward');
  });
});
