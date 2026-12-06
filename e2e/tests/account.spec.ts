import AxeBuilder from '@axe-core/playwright';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, openAccount, signIn } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';

// Passkeys and sessions are account state: each test gets its own server.
test.use({ isolated: true });

const passkeys = (page: import('@playwright/test').Page) => page.getByRole('list', { name: en['passkeys.list'] }).getByRole('listitem');

test('revoking a session signs the other browser out within 5 s', async ({ page, server, browser }) => {
  const owner = await ensureOwner(page, server);
  await signIn(page, owner);

  const other = await browser.newContext({ baseURL: server.url });
  try {
    const otherPage = await other.newPage();
    await signIn(otherPage, owner);

    await openAccount(page);
    const rows = page.getByRole('list', { name: en['sessions.list'] }).getByRole('listitem');
    // Setup's own session is still live, so there are three: this one, the other browser's, and that.
    await expect(rows).toHaveCount(3);
    await expect(rows.filter({ hasText: en['sessions.thisDevice'] })).toHaveCount(1);
    for (const left of [2, 1]) {
      await rows.filter({ hasNotText: en['sessions.thisDevice'] }).first().getByRole('button', { name: en['sessions.signOut'] }).click();
      await expect(rows).toHaveCount(left);
    }

    // Nothing is polled: the other browser notices on its next call to the server.
    await otherPage.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.security'] }).click();
    await otherPage.waitForURL((url) => url.pathname === '/signin', { timeout: 5000 });
  } finally {
    await other.close();
  }
});

test('last passkey cannot be removed', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openAccount(page);
  await expect(passkeys(page)).toHaveCount(1);

  await page.getByRole('button', { name: new RegExp(en['passkeys.remove']) }).click();
  await confirmSudo(page);
  await expect(page.getByRole('alert')).toContainText('Add another passkey before removing this one.');
  await expect(passkeys(page)).toHaveCount(1);
});

test('second passkey added in My account removes the reminder', async ({ page, server }) => {
  const laptop = await signIn(page, await ensureOwner(page, server));
  await openAccount(page);
  const reminder = page.getByText(en['passkeys.reminder']);
  await expect(reminder).toBeVisible();

  // Adding a passkey needs sudo, and the sudo answer needs the owner's passkey; the server then
  // refuses a second passkey from the device that already has one. So open the sudo window with
  // another change first (new recovery codes), then switch to a second virtual authenticator.
  await page.getByRole('button', { name: en['recovery.generate'] }).click();
  await confirmSudo(page);
  await page.getByLabel(en['recovery.saved']).check();
  await page.getByRole('button', { name: en['recovery.continue'] }).click();
  await laptop.remove();
  await addAuthenticator(page);
  await page.getByRole('button', { name: en['passkeys.add'] }).click();
  await expect(passkeys(page)).toHaveCount(2);
  await expect(reminder).toHaveCount(0);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`My account and Security have no serious accessibility violations (${scheme})`, async ({ page, server }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await signIn(page, await ensureOwner(page, server));
    const blocking = async () => {
      await page.waitForLoadState('networkidle');
      const { violations } = await new AxeBuilder({ page }).analyze();
      return violations
        .filter((v) => v.impact === 'serious' || v.impact === 'critical')
        .map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`);
    };
    await openAccount(page);
    expect(await blocking()).toEqual([]);
    await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.security'] }).click();
    await expect(page.getByRole('heading', { name: en['security.allowlist.title'] })).toBeVisible();
    expect(await blocking()).toEqual([]);
  });
}
