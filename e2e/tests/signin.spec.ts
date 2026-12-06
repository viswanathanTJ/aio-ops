import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, openAccount, signIn, signOut } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { totp } from '../fixtures/totp.ts';

for (const scheme of ['light', 'dark'] as const) {
  test(`sign-in page renders and is accessible (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/signin');
    await expect(page).toHaveTitle(`${en['signin.title']} · ${en['app.name']}`);
    await expect(page.getByRole('button', { name: en['signin.passkey'] })).toBeVisible();
    await expect(page.getByRole('button', { name: en['signin.recovery.link'] })).toBeVisible();
    await page.getByRole('button', { name: en['signin.password.link'] }).click();
    await expect(page.getByRole('heading', { name: en['signin.title'] })).toBeFocused();
    await page.waitForLoadState('networkidle');
    const { violations } = await new AxeBuilder({ page }).analyze();
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
  });
}

// These tests spend or change account state (a password, recovery codes, lockout counters, the
// clock), so each gets its own server.
test.describe('sign-in journeys', () => {
  test.use({ isolated: true });

  const signInButton = (page: Page) => page.getByRole('button', { name: en['signin.password.link'] });

  test('password and TOTP set in My account, then password+TOTP sign-in', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await signIn(page, owner);
    await openAccount(page);

    await page.getByLabel(en['password.new']).fill('correct horse battery staple');
    await page.getByRole('button', { name: en['password.set'], exact: true }).click();
    await confirmSudo(page);
    await expect(page.getByText(en['password.saved'])).toBeVisible();

    await page.getByText(en['totp.manual']).click();
    const secret = (await page.getByTestId('totp-secret').textContent())!.trim();
    await page.getByLabel(en['totp.code']).fill(totp(secret, await server.clock.now()));
    await page.getByRole('button', { name: en['totp.confirm'] }).click();
    await expect(page.getByText(en['totp.done'])).toBeVisible();

    await signOut(page);
    // The enrolment used this 30-second step; a second code for the same user needs the next one.
    await server.clock.advance(30);
    await signInButton(page).click();
    await page.getByLabel(en['signin.username']).fill(owner.username);
    await page.getByLabel(en['signin.password'], { exact: true }).fill('correct horse battery staple');
    await page.getByRole('button', { name: en['signin.continue'] }).click();
    await page.getByLabel(en['signin.totp.code']).fill(totp(secret, await server.clock.now()));
    await page.getByRole('button', { name: en['signin.verify'] }).click();
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  });

  test('lockout after 5 failures shows the lockout message, and unlocks after 15 minutes', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await page.goto('/signin');
    await signInButton(page).click();
    const attempt = async () => {
      await page.getByLabel(en['signin.username']).fill(owner.username);
      await page.getByLabel(en['signin.password'], { exact: true }).fill('not the password at all');
      await page.getByRole('button', { name: en['signin.continue'] }).click();
    };
    for (let i = 0; i < 5; i++) {
      await attempt();
      await expect(page.getByRole('alert')).toBeVisible();
    }
    await attempt();
    await expect(page.getByRole('alert')).toContainText(en['error.locked']);

    await server.clock.advance(900);
    await attempt();
    await expect(page.getByRole('alert')).toContainText(en['error.mismatch']);
    // Passkey sign-in works again as well.
    await signIn(page, owner);
  });

  test('recovery code works once and shows codes-left banner', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    const code = owner.recoveryCodes[0];
    const useCode = async () => {
      await page.goto('/signin');
      await page.getByRole('button', { name: en['signin.recovery.link'] }).click();
      await page.getByLabel(en['signin.username']).fill(owner.username);
      await page.getByLabel(en['signin.recovery.code']).fill(code);
      await page.getByRole('button', { name: en['signin.verify'] }).click();
    };

    await useCode();
    await page.waitForURL((url) => url.pathname === '/');
    const banner = page.getByRole('status').filter({ hasText: '9 recovery codes left' });
    await expect(banner).toBeVisible();
    await banner.getByRole('button', { name: en['banner.dismiss'] }).click();
    await expect(banner).toHaveCount(0);

    await signOut(page);
    await useCode();
    await expect(page.getByRole('alert')).toContainText(en['error.mismatch']);
    await expect(page).toHaveURL(/\/signin$/);
  });

  test('stale session cookie still allows sign-in', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    const auth = await signIn(page, owner);
    const stale = await page.context().cookies();
    expect(stale.length).toBeGreaterThan(0);
    await signOut(page);

    // The browser still sends the cookie of the session that was signed out.
    await page.context().addCookies(stale);
    await page.goto('/signin');
    await page.getByRole('button', { name: en['signin.passkey'] }).click();
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
    await auth.remove();
  });
});
