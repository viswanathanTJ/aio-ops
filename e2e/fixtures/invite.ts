import { expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { sudoThen } from './owner.ts';
import { totp } from './totp.ts';
import { addAuthenticator, type VirtualAuthenticator } from './webauthn.ts';

/** Everything about an accepted invite that a later test may need. */
export interface Invitee {
  /** Its own browser context, so it holds its own cookies and its own virtual authenticator. */
  context: BrowserContext;
  page: Page;
  username: string;
  authenticator?: VirtualAuthenticator;
  totpSecret?: string;
  password?: string;
}

export const INVITEE_PASSWORD = 'correct horse battery staple';

/** The display name `acceptInvite` gives an invitee, as shown in the top bar. */
export const displayNameOf = (username: string) => `${username} Tester`;

/**
 * Drives the Users screen as the signed-in owner (whose authenticator must be attached for the
 * step-up) and returns the invite link. Opens /users first when the page is elsewhere.
 */
export async function createInvite(page: Page, role: 'operator' | 'viewer', email?: string): Promise<string> {
  if (new URL(page.url()).pathname !== '/users') {
    await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.users'] }).click();
    await page.waitForURL((url) => url.pathname === '/users');
  }
  await page.getByRole('button', { name: en['invite.open'] }).click();
  const dialog = page.getByRole('dialog', { name: en['invite.title'] });
  await dialog.getByRole('radio', { name: new RegExp(`^${en[role === 'operator' ? 'invite.role.operator' : 'invite.role.viewer']}`) }).check();
  if (email) await dialog.getByLabel(en['invite.email']).fill(email);
  await dialog.getByRole('button', { name: en['invite.create'] }).click();

  const link = dialog.getByLabel(en['invite.link']);
  await sudoThen(page, link);
  const url = await link.inputValue();
  await dialog.getByRole('button', { name: en['invite.done'] }).click();
  await expect(dialog).toBeHidden();
  return url;
}

/** The server's test clock, found from the link's own origin (test-hook builds only). */
async function serverNow(link: string): Promise<number> {
  const res = await fetch(`${new URL(link).origin}/__test/clock`);
  return ((await res.json()) as { now: number }).now;
}

/**
 * Opens `link` in a new browser context, fills the profile, adds the chosen sign-in method,
 * finishes, saves the recovery codes and waits for the app to open signed in.
 */
export async function acceptInvite(
  browser: Browser,
  link: string,
  opts: { username: string; method: 'passkey' | 'password' }
): Promise<Invitee> {
  const context = await browser.newContext({ baseURL: new URL(link).origin });
  const page = await context.newPage();
  const invitee: Invitee = { context, page, username: opts.username };
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  if (opts.method === 'passkey') invitee.authenticator = await addAuthenticator(page);

  await page.goto(link);
  await page.getByLabel(en['invite.accept.username']).fill(opts.username);
  await page.getByLabel(en['invite.accept.name']).fill(displayNameOf(opts.username));
  await button(en['invite.accept.continue']).click();

  await page.getByRole('heading', { name: en['invite.accept.method.title'] }).waitFor();
  if (opts.method === 'passkey') {
    await button(en['invite.accept.passkey']).click();
    await expect(page.getByText(en['invite.accept.passkeyAdded'])).toBeVisible();
  } else {
    await button(en['invite.accept.password']).click();
    await page.getByLabel(en['invite.accept.password.label']).fill(INVITEE_PASSWORD);
    await button(en['invite.accept.password.save']).click();
    await page.getByText(en['totp.manual']).click();
    invitee.totpSecret = (await page.getByTestId('totp-secret').textContent())!.trim();
    invitee.password = INVITEE_PASSWORD;
    await page.getByLabel(en['totp.code']).fill(totp(invitee.totpSecret, await serverNow(link)));
    await button(en['totp.confirm']).click();
    await expect(page.getByText(en['totp.done'])).toBeVisible();
  }
  await button(en['invite.accept.finish']).click();
  await page.getByRole('heading', { name: en['invite.accept.codes.title'] }).waitFor();
  await page.getByLabel(en['recovery.saved']).check();
  await button(en['recovery.continue']).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  return invitee;
}
