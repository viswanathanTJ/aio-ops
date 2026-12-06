import { describe, expect, it } from 'vitest';
import { totp } from '../../../../e2e/fixtures/totp.ts';

// RFC 6238 appendix B, SHA-1, secret "12345678901234567890" (base32 below), last 6 of the 8-digit codes.
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('e2e totp helper', () => {
  it('matches RFC 6238 vectors', () => {
    expect(totp(SECRET, 59)).toBe('287082');
    expect(totp(SECRET, 1111111109)).toBe('081804');
    expect(totp(SECRET, 1111111111)).toBe('050471');
    expect(totp(SECRET, 1234567890)).toBe('005924');
    expect(totp(SECRET, 2000000000)).toBe('279037');
    expect(totp(SECRET, 20000000000)).toBe('353130');
  });
});
