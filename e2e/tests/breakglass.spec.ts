import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { addAuthenticator, type VirtualAuthenticator, type VirtualCredential } from '../fixtures/webauthn.ts';

// Resetting passkeys spends the owner's credentials: own server.
test.use({ isolated: true });

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

/** Chrome allows one virtual authenticator at a time: drop the current one, add one holding `credentials`. */
async function swapAuthenticator(
  page: Page,
  current: VirtualAuthenticator | null,
  credentials: VirtualCredential[]
): Promise<VirtualAuthenticator> {
  await current?.remove();
  const next = await addAuthenticator(page);
  await next.importCredentials(credentials);
  return next;
}

async function tryPasskeySignIn(page: Page) {
  await page.goto('/signin');
  await button(page, en['signin.passkey']).click();
}

test('reset-passkeys link re-enrols a passkey and shows new recovery codes', async ({ page, server }) => {
  const owner = await ensureOwner(page, server);

  const reset = await server.cli(['user', 'reset-passkeys', owner.username]);
  expect(reset.code, reset.stderr).toBe(0);
  const link = reset.stdout.match(/Enrolment link \(valid 30 minutes, single use\): (\S+)/)?.[1];
  expect(link, reset.stdout).toBeTruthy();

  // Enrol on a blank authenticator.
  let auth = await addAuthenticator(page);
  await page.goto(link!);
  await expect(page.getByRole('heading', { name: en['enrol.heading'].replace('{username}', owner.username) })).toBeFocused();
  // The token is moved out of the address bar.
  expect(new URL(page.url()).search).toBe('');
  await expect(button(page, en['enrol.finish'])).toBeDisabled();
  await button(page, en['enrol.create']).click();
  await expect(page.getByText(en['enrol.added'].replace('{n}', '1'))).toBeVisible();
  await button(page, en['enrol.finish']).click();

  const items = page.getByRole('list', { name: en['recovery.list'] }).getByRole('listitem');
  await expect(items).toHaveCount(10);
  const newCodes = await items.allTextContents();
  expect(newCodes).not.toContain(owner.recoveryCodes[0]);
  await page.getByLabel(en['recovery.saved']).check();
  await button(page, en['recovery.continue']).click();
  await page.getByRole('link', { name: en['enrol.signin'] }).click();
  await page.waitForURL((url) => url.pathname === '/signin');
  const newCredentials = await auth.credentials();
  expect(newCredentials).toHaveLength(1);

  // The old credential no longer works...
  auth = await swapAuthenticator(page, auth, owner.credentials);
  await tryPasskeySignIn(page);
  await expect(page.getByRole('alert')).toContainText(en['error.mismatch']);
  await expect(page).toHaveURL(/\/signin$/);

  // ...the new one does.
  auth = await swapAuthenticator(page, auth, newCredentials);
  await tryPasskeySignIn(page);
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();

  // An old recovery code is rejected.
  await page.context().clearCookies();
  await page.goto('/signin');
  await button(page, en['signin.recovery.link']).click();
  await page.getByLabel(en['signin.username']).fill(owner.username);
  await page.getByLabel(en['signin.recovery.code']).fill(owner.recoveryCodes[0]);
  await button(page, en['signin.verify']).click();
  await expect(page.getByRole('alert')).toContainText(en['error.mismatch']);

  // The link works once.
  await page.goto(link!);
  await expect(page.getByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  await auth.remove();
});
