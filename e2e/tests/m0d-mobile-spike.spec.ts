// Spike (controller-measured): under the full Pixel 7 device profile with `isMobile: true` in
// Chromium, CDP virtual authenticators work (`addAuthenticator`, `ensureOwner`), so `mobile()`
// needs no `isMobile: false` fallback. This spec keeps that finding under test.
import { ensureOwner } from '../fixtures/owner.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';
import { expect, test } from '../fixtures/server.ts';
import { mobile } from './m0d-mobile.ts';

test.use(mobile('Pixel 7'));

test('virtual authenticator and setup wizard work under Pixel 7 emulation', async ({ page, server }) => {
  await page.goto('/signin');
  const auth = await addAuthenticator(page);
  expect(await page.evaluate(() => typeof navigator.credentials?.create)).toBe('function');
  expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true);
  await auth.remove();
  const owner = await ensureOwner(page, server);
  expect(owner.credentials.length).toBeGreaterThan(0);
});
