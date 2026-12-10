// Owned by M0d. The passkey-first sign-in journeys. Written once: the phone config
// (m0d-mobile.config.ts) reruns every spec under Pixel 7, iPhone 14 and 360 px.
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, openAccount, signIn, signOut, signin } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';
import { totp } from '../fixtures/totp.ts';
import { navTo } from './m0d-mobile.ts';
import { settleAnimations } from '../fixtures/helpers.ts';

const PASSWORD = 'correct horse battery staple';
const rawError = (name: string) => en['access.passkey.detail.raw'].replace('{name}', name);

/** Six digits that are not the code for `now` or a step either side. */
function wrongCode(secret: string, now: number): string {
  const valid = [-30, 0, 30].map((d) => totp(secret, now + d));
  for (let i = 0; ; i++) {
    const c = String(i).padStart(6, '0');
    if (!valid.includes(c)) return c;
  }
}

test('passkey_signin', async ({ page, server }) => {
  const owner = await ensureOwner(page, server);
  await signIn(page, owner);
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
});

test('passkey_cancel_names_error', async ({ page, server }) => {
  await ensureOwner(page, server);
  // An authenticator that holds no passkey for this site: the prompt ends as a cancel.
  await addAuthenticator(page);
  await page.goto('/signin');
  await page.getByRole('button', { name: en['access.signin.passkey'], exact: true }).click();
  await expect(page.getByText(en['access.signin.cancelled'])).toBeVisible();
  await expect(page.getByText(rawError('NotAllowedError'))).toBeVisible();
  await expect(page.getByRole('button', { name: en['access.signin.other'], exact: true })).toHaveAttribute(
    'aria-expanded',
    'true'
  );
  await expect(page.getByRole('button', { name: en['access.signin.recoveryCode'], exact: true })).toBeVisible();
});

test('signin_main_view_is_accessible', async ({ page }) => {
  await page.goto('/signin');
  await expect(page.getByRole('button', { name: en['access.signin.passkey'], exact: true })).toBeVisible();
  // Let the fade-in end: axe reads colours mid-fade as low contrast.
  await settleAnimations(page);
  const { violations } = await new AxeBuilder({ page }).analyze();
  const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
});

// These spend or change account state (a password, a recovery code, the sudo window, the clock).
test.describe('journeys that change account state', () => {
  test.use({ isolated: true });

  test('password_and_totp_signin', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await signIn(page, owner);
    await openAccount(page);
    await page.getByLabel(en['password.new']).fill(PASSWORD);
    await page.getByRole('button', { name: en['password.set'], exact: true }).click();
    await confirmSudo(page);
    await expect(page.getByText(en['password.saved'])).toBeVisible();
    await page.getByText(en['totp.manual']).click();
    const secret = (await page.getByTestId('totp-secret').textContent())!.trim();
    await page.getByLabel(en['totp.code']).fill(totp(secret, await server.clock.now()));
    await page.getByRole('button', { name: en['totp.confirm'] }).click();
    await expect(page.getByText(en['totp.done'])).toBeVisible();

    await signOut(page);
    await server.clock.advance(30);
    await signin.other(page, en['access.signin.pwAndCode']);
    await signin.password(page, owner.username, PASSWORD);
    const totpHeading = page.getByRole('heading', { name: en['access.signin.totp.title'] });
    await expect(totpHeading).toBeVisible();

    // A wrong code says how many tries are left (C3).
    await signin.totp(page, wrongCode(secret, await server.clock.now()));
    await expect(page.getByRole('alert')).toContainText(en['access.signin.triesLeft'].replace('{n}', '4'));

    // Past the ticket's five minutes the code view sends the person back to the password (C2).
    await server.clock.advance(301);
    await signin.totp(page, totp(secret, await server.clock.now()));
    const pwHeading = page.getByRole('heading', { name: en['access.signin.pw.title'] });
    await expect(pwHeading).toBeVisible();
    await expect(page.getByRole('alert')).toContainText(en['access.signin.expired']);

    await signin.password(page, owner.username, PASSWORD);
    await expect(totpHeading).toBeVisible();
    await signin.totp(page, totp(secret, await server.clock.now()));
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  });

  test('recovery_code_signin', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await page.goto('/signin');
    await signin.other(page, en['access.signin.recoveryCode']);
    await signin.recovery(page, owner.username, owner.recoveryCodes[1]);
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  });

  test('wrong_password_message', async ({ page, server }) => {
    const owner = await ensureOwner(page, server);
    await page.goto('/signin');
    await signin.other(page, en['access.signin.pwAndCode']);
    await signin.password(page, owner.username, 'not the password at all');
    await expect(page.getByRole('alert')).toContainText(en['access.signin.mismatch']);
    await expect(page).toHaveURL(/\/signin$/);
  });

  test('sudo_on_phone_is_sheet_and_works', async ({ page, server }, info) => {
    await signIn(page, await ensureOwner(page, server));
    await navTo(page, en['nav.security']);
    await expect(page.getByRole('heading', { name: en['security.allowlist.title'] })).toBeVisible();

    // Add the address the server sees us at, so the new entry cannot lock this browser out.
    const prefix = en['security.allowlist.yourIp'].split('{ip}')[0];
    const text = (await page.getByText(new RegExp(`^${prefix}`)).textContent()) ?? '';
    await page.getByLabel(en['security.allowlist.cidr']).fill(text.replace(prefix, '').trim());
    await page.getByRole('button', { name: en['security.allowlist.add'] }).click();

    const dialog = page.getByRole('dialog', { name: en['sudo.title'] });
    await expect(dialog).toBeVisible();
    if (info.project.use.isMobile) await expectBottomSheet(page, dialog, info.project.use.viewport!.width);
    await confirmSudo(page);
    await expect(
      page.getByRole('list', { name: en['security.allowlist.list'] }).getByRole('listitem')
    ).toHaveCount(1);
  });
});

/** A bottom sheet spans the viewport's width and sits on its bottom edge. */
async function expectBottomSheet(page: Page, dialog: ReturnType<Page['getByRole']>, nominalWidth: number) {
  // Let the slide-in finish: the box moves while it runs.
  await settleAnimations(page);
  const box = (await dialog.boundingBox())!;
  const innerHeight = await page.evaluate(() => window.innerHeight);
  expect(box.x, 'sheet left edge').toBeCloseTo(0, 0);
  expect(box.width, 'sheet width').toBeGreaterThanOrEqual(nominalWidth - 2);
  expect(box.y + box.height, 'sheet bottom').toBeLessThanOrEqual(innerHeight + 2);
  expect(box.y + box.height, 'sheet bottom').toBeGreaterThanOrEqual(innerHeight - 2);
  expect(box.y, 'sheet top').toBeGreaterThan(0);
}
