import { describe, expect, it } from 'vitest';
import { buildRecoveryKit } from './recoveryKit';

describe('recovery kit', () => {
  it('kit lists url, username, all codes and both break-glass commands', () => {
    const codes = Array.from({ length: 10 }, (_, i) => `ABCDE-0000${i}`);
    const kit = buildRecoveryKit({ panelUrl: 'https://ops.example.com', username: 'owner', codes });
    expect(kit).toContain('AIO Ops recovery kit');
    expect(kit).toContain('https://ops.example.com');
    expect(kit).toContain('owner');
    for (const c of codes) expect(kit).toContain(c);
    expect(kit).toContain('Break-glass (run as root over SSH)');
    expect(kit).toContain('sudo aio-ops allowlist add <your-ip>');
    expect(kit).toContain('sudo aio-ops user reset-passkeys owner');
  });
});
