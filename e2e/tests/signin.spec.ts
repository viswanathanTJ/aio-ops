import AxeBuilder from '@axe-core/playwright';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, openAccount, signIn, signOut, signin } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { settleAnimations } from '../fixtures/helpers.ts';
import { totp } from '../fixtures/totp.ts';

for (const scheme of ['light', 'dark'] as const) {
  test(`sign-in page renders and is accessible (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/signin');
    await expect(page).toHaveTitle(`${en['access.signin.pageTitle']} · ${en['app.name']}`);
    await expect(page.getByRole('button', { name: en['access.signin.passkey'] })).toBeVisible();
    const other = page.getByRole('button', { name: en['access.signin.other'], exact: true });
    await expect(other).toHaveAttribute('aria-expanded', 'false');
    await other.click();
    await expect(other).toHaveAttribute('aria-expanded', 'true');
    await expect(page.getByRole('button', { name: en['access.signin.recoveryCode'] })).toBeVisible();
    await page.getByRole('button', { name: en['access.signin.pwAndCode'] }).click();
    await expect(page.getByRole('heading', { name: en['access.signin.pw.title'] })).toBeFocused();
    await page.waitForLoadState('networkidle');
    // Let the fade-in end: axe reads colours mid-fade as low contrast.
    await settleAnimations(page);
    const { violations } = await new AxeBuilder({ page }).analyze();
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
  });
}

// These tests spend or change account state (a password, recovery codes, lockout counters, the
// clock), so each gets its own server.
test.describe('sign-in journeys', () => {
  test.use({ isolated: true });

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
    await signin.other(page, en['access.signin.pwAndCode']);
    await signin.password(page, owner.username, 'correct horse battery staple');
    await expect(page.getByRole('heading', { name: en['access.signin.totp.title'] })).toBeVisible();
    await signin.totp(page, totp(secret, await server.clock.now()));
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  });

  test('lockout after 5 failures shows the lockout message, and unlocks after 15 minutes', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await page.goto('/signin');
    await signin.other(page, en['access.signin.pwAndCode']);
    const attempt = () => signin.password(page, owner.username, 'not the password at all');
    for (let i = 0; i < 4; i++) {
      await attempt();
      await expect(page.getByRole('alert')).toContainText(en['access.signin.mismatch']);
    }
    // The fifth failure locks the account: the lockout view replaces the form.
    await attempt();
    await expect(page.getByRole('heading', { name: en['access.signin.lock.title'] })).toBeVisible();
    // An attempt while locked, even with the right shape of request, is refused with the lockout view.
    await page.getByRole('button', { name: en['access.signin.back'], exact: true }).click();
    await signin.other(page, en['access.signin.pwAndCode']);
    await attempt();
    await expect(page.getByRole('heading', { name: en['access.signin.lock.title'] })).toBeVisible();

    await server.clock.advance(900);
    await page.getByRole('button', { name: en['access.signin.back'], exact: true }).click();
    await signin.other(page, en['access.signin.pwAndCode']);
    await attempt();
    await expect(page.getByRole('alert')).toContainText(en['access.signin.mismatch']);
    // Passkey sign-in works again as well.
    await signIn(page, owner);
  });

  test('recovery code works once and shows codes-left banner', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    const code = owner.recoveryCodes[0];
    const useCode = async () => {
      await page.goto('/signin');
      await signin.other(page, en['access.signin.recoveryCode']);
      await signin.recovery(page, owner.username, code);
    };

    await useCode();
    await page.waitForURL((url) => url.pathname === '/');
    const banner = page.getByRole('status').filter({ hasText: '9 recovery codes left' });
    await expect(banner).toBeVisible();
    await banner.getByRole('button', { name: en['banner.dismiss'] }).click();
    await expect(banner).toHaveCount(0);

    await signOut(page);
    await useCode();
    await expect(page.getByRole('alert')).toContainText(en['access.signin.mismatch']);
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
    await page.getByRole('button', { name: en['access.signin.passkey'] }).click();
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
    await auth.remove();
  });
});
