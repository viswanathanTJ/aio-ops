import { expect, type Download, type Locator, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { en } from '../../web/src/lib/i18n/en.ts';
import type { Server } from './server.ts';
import { addAuthenticator, type VirtualAuthenticator, type VirtualCredential } from './webauthn.ts';

export interface Owner {
  username: string;
  recoveryCodes: string[];
  /** The owner's passkey as the virtual authenticator holds it; `signIn` keeps the sign count current. */
  credentials: VirtualCredential[];
}

/** Mirrors `KIT_FILENAME` in web/src/lib/setup/recoveryKit.ts (the e2e project does not import app code that touches the DOM). */
export const KIT_FILENAME = 'aio-ops-recovery-kit.txt';

/** The display name the wizard gives the owner; the Users screen and top bar show it. */
export const OWNER_DISPLAY_NAME = 'Test Owner';

const button = (page: Pick<Page, 'getByRole'>, name: string) => page.getByRole('button', { name, exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { name });

/** The setup wizard (welcome, account, passkey, recovery, done), one step at a time, for the specs that exercise it and for `ensureOwner`. */
export const wizard = {
  /** Opens the setup link, leaves the welcome screen and creates the owner account. */
  async owner(page: Page, server: Server, username = 'owner') {
    await page.goto(server.setupUrl());
    await button(page, en['access.setup.welcome.cta']).click();
    await heading(page, en['access.setup.account.title']).waitFor();
    await page.getByLabel(en['access.setup.account.name'], { exact: true }).fill(OWNER_DISPLAY_NAME);
    await page.getByLabel(en['access.setup.account.username'], { exact: true }).fill(username);
    await button(page, en['access.setup.continue']).click();
    await heading(page, en['access.setup.passkey.title']).waitFor();
  },

  /** Registers the first passkey; the screen moves on to the recovery codes by itself. */
  async passkey(page: Page) {
    await button(page, en['access.setup.passkey.cta']).click();
    await heading(page, en['access.setup.recovery.title']).waitFor();
  },

  /** The recovery codes on screen: the brand code grid is a list named "Recovery codes". */
  async codes(page: Page): Promise<string[]> {
    const items = page.getByRole('list', { name: en['access.brand.codesLabel'] }).getByRole('listitem');
    await expect(items).toHaveCount(10);
    return items.allTextContents();
  },

  /** Ticks "I saved them somewhere safe". */
  async ack(page: Page) {
    await page.getByLabel(en['access.setup.recovery.ack']).check();
  },

  /** Downloads the recovery kit and returns the file. */
  async kit(page: Page): Promise<{ download: Download; text: string }> {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      button(page, en['access.setup.recovery.kit']).click()
    ]);
    const text = await readFile(await download.path(), 'utf8');
    return { download, text };
  },

  finishButton: (page: Page) => button(page, en['access.setup.recovery.finish']),

  /** Finishes setup: the done screen shows, then "Open dashboard" opens the app signed in. */
  async finish(page: Page) {
    await wizard.finishButton(page).click();
    await expect(heading(page, en['access.setup.done.title'])).toBeVisible();
    await page.getByRole('link', { name: en['access.setup.done.cta'] }).click();
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  }
};

/**
 * Runs the wizard once per file server (username `owner`, one passkey, codes saved, kit
 * downloaded) and returns what later tests need to sign in. The page is left signed out with no
 * authenticator, so every test exercises `signIn`.
 */
export async function ensureOwner(page: Page, server: Server): Promise<Owner> {
  if (server.owner) return server.owner;
  const auth = await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  const recoveryCodes = await wizard.codes(page);
  await wizard.ack(page);
  await wizard.kit(page);
  await wizard.finish(page);
  const credentials = await auth.credentials();
  await auth.remove();
  await page.context().clearCookies();
  await page.evaluate(() => sessionStorage.clear());
  server.owner = { username: 'owner', recoveryCodes, credentials };
  return server.owner;
}

/**
 * Signs the owner in through the sign-in page with a discoverable passkey, on a new virtual
 * authenticator that holds the owner's credentials. Returns the authenticator.
 */
export async function signIn(page: Page, owner: Owner): Promise<VirtualAuthenticator> {
  const auth = await addAuthenticator(page);
  await auth.importCredentials(owner.credentials);
  await page.goto('/signin');
  await button(page, en['access.signin.passkey']).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  // The server remembers the sign count: the next import must carry the new one.
  owner.credentials = await auth.credentials();
  return auth;
}

/** The sign-in page's other ways (password and code, recovery code), for the specs that exercise them. */
export const signin = {
  /** Opens "Other ways to sign in" if closed, then picks `way` (`access.signin.pwAndCode` or `access.signin.recoveryCode`). */
  async other(page: Page, way: string) {
    const toggle = button(page, en['access.signin.other']);
    if ((await toggle.getAttribute('aria-expanded')) !== 'true') await toggle.click();
    await button(page, way).click();
  },

  /** Password view: username and password, then Continue (the page is already on the password view). */
  async password(page: Page, username: string, password: string) {
    // Every sign-in view stays in the DOM (hidden), so the two Username fields are told apart by id.
    await page.locator('#signin-username').fill(username);
    await page.getByLabel(en['access.signin.pw.password'], { exact: true }).fill(password);
    await button(page, en['access.signin.continue']).click();
  },

  /** The six authenticator-code boxes: types the digits one by one, then Verify. */
  async totp(page: Page, code: string) {
    await page.getByLabel(en['access.signin.totp.digit'].replace('{n}', '1'), { exact: true }).click();
    await page.keyboard.type(code);
    await button(page, en['access.signin.totp.verify']).click();
  },

  /** Recovery view reached from the main view (username and code), then Continue. */
  async recovery(page: Page, username: string, code: string) {
    await page.locator('#signin-rec-username').fill(username);
    await page.getByLabel(en['access.signin.rec.code'], { exact: true }).fill(code);
    await button(page, en['access.signin.continue']).click();
  }
};

/** Answers the "Confirm it's you" dialog with the passkey (the owner's authenticator must be present). */
export async function confirmSudo(page: Page) {
  const dialog = page.getByRole('dialog', { name: en['sudo.title'] });
  await button(dialog, en['sudo.passkey']).click();
  await expect(dialog).toBeHidden();
}

/**
 * For an action that may or may not ask for step-up: waits until `done` shows or the "Confirm it's
 * you" dialog does, answers the dialog if it came, then waits for `done`.
 */
export async function sudoThen(page: Page, done: Locator) {
  const sudo = page.getByRole('dialog', { name: en['sudo.title'] });
  await expect(done.or(sudo)).toBeVisible();
  if (await sudo.isVisible()) await confirmSudo(page);
  await expect(done).toBeVisible();
}

/**
 * For an action whose result is only a change that `check` can assert, such as a select that keeps
 * its value: retries `check`, answering the step-up dialog whenever it shows.
 */
export async function sudoUntil(page: Page, check: () => Promise<void>) {
  const sudo = page.getByRole('dialog', { name: en['sudo.title'] });
  await expect(async () => {
    if (await sudo.isVisible()) await confirmSudo(page);
    await check();
  }).toPass({ timeout: 15_000, intervals: [300] });
}

/** Opens My account from the profile menu in the top bar. */
export async function openAccount(page: Page) {
  await page.getByRole('button', { name: en['topbar.profile'] }).click();
  await page.getByRole('link', { name: en['topbar.myAccount'] }).click();
  await expect(page.getByRole('heading', { name: en['passkeys.title'] })).toBeVisible();
}

/** Signs out from the profile menu and waits for the sign-in page. */
export async function signOut(page: Page) {
  await page.getByRole('button', { name: en['topbar.profile'] }).click();
  await page.getByRole('banner').getByRole('button', { name: en['topbar.signOut'] }).click();
  await page.waitForURL((url) => url.pathname === '/signin');
}
