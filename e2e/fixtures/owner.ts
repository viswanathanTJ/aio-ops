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

/** The setup wizard, one step at a time, for the specs that exercise it and for `ensureOwner`. */
export const wizard = {
  /** Opens the setup link and creates the owner account (step 1). */
  async owner(page: Page, server: Server, username = 'owner') {
    await page.goto(server.setupUrl());
    await heading(page, en['setup.owner.title']).waitFor();
    await page.getByLabel(en['setup.owner.username']).fill(username);
    await page.getByLabel(en['setup.owner.name']).fill(OWNER_DISPLAY_NAME);
    await button(page, en['setup.owner.save']).click();
  },

  /** Registers the first passkey (step 2). */
  async passkey(page: Page) {
    await button(page, en['setup.passkey.create']).click();
    await heading(page, en['setup.second.title']).waitFor();
  },

  /** Step 3: skip the second passkey. */
  async skipSecond(page: Page) {
    await button(page, en['setup.second.skip']).click();
    await heading(page, en['setup.recovery.title']).waitFor();
  },

  /** The recovery codes on screen (step 4). */
  async codes(page: Page): Promise<string[]> {
    const items = page.getByRole('list', { name: en['recovery.list'] }).getByRole('listitem');
    await expect(items).toHaveCount(10);
    return items.allTextContents();
  },

  /** Ticks "I saved these" and continues (step 4 to 5). */
  async saveCodes(page: Page) {
    await page.getByLabel(en['recovery.saved']).check();
    await button(page, en['recovery.continue']).click();
    await heading(page, en['setup.kit.title']).waitFor();
  },

  /** Downloads the recovery kit (step 5) and returns the file. */
  async kit(page: Page): Promise<{ download: Download; text: string }> {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      button(page, en['setup.kit.download']).click()
    ]);
    const text = await readFile(await download.path(), 'utf8');
    await heading(page, en['setup.allowlist.title']).waitFor();
    return { download, text };
  },

  /** Step 6: skip the IP allowlist. */
  async skipAllowlist(page: Page) {
    await page.getByLabel(en['setup.allowlist.skip']).check();
    await button(page, en['setup.allowlist.save']).click();
    await heading(page, en['setup.password.title']).waitFor();
  },

  finishButton: (page: Page) => button(page, en['setup.finish']),

  /** Finishes setup: the success copy shows, then the app opens signed in. */
  async finish(page: Page) {
    await button(page, en['setup.finish']).click();
    await expect(page.getByText(en['setup.complete'])).toBeVisible();
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  }
};

/**
 * Runs the wizard once per file server (username `owner`, one passkey, codes saved, kit
 * downloaded, allowlist skipped) and returns what later tests need to sign in. The page is left
 * signed out with no authenticator, so every test exercises `signIn`.
 */
export async function ensureOwner(page: Page, server: Server): Promise<Owner> {
  if (server.owner) return server.owner;
  const auth = await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  await wizard.skipSecond(page);
  const recoveryCodes = await wizard.codes(page);
  await wizard.saveCodes(page);
  await wizard.kit(page);
  await wizard.skipAllowlist(page);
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
  await button(page, en['signin.passkey']).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  // The server remembers the sign count: the next import must carry the new one.
  owner.credentials = await auth.credentials();
  return auth;
}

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
