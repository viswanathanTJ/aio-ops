// Spike (controller-measured): under the full Pixel 7 device profile with `isMobile: true` in
// Chromium, CDP virtual authenticators work (`addAuthenticator`, `ensureOwner`), so `mobile()`
// needs no `isMobile: false` fallback. This spec keeps that finding under test.
import { ensureOwner, signIn } from '../fixtures/owner.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';
import { expect, test } from '../fixtures/server.ts';
import { en } from '../../web/src/lib/i18n/en.ts';
import { mobile } from './m0d-mobile.ts';

test.describe('Pixel 7', () => {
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
});

test.describe('iPhone 14', () => {
  test.use(mobile('iPhone 14'));

  test('passkey_signin_under_iphone14_viewport', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await signIn(page, owner);
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  });
});
