import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, signIn } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';

// Changing the allowlist spends the sudo window and these tests move the clock: own server each.
test.use({ isolated: true });

const sudoDialog = (page: Page) => page.getByRole('dialog', { name: en['sudo.title'] });

async function openSecurity(page: Page) {
  await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.security'] }).click();
  await expect(page.getByRole('heading', { name: en['security.allowlist.title'] })).toBeVisible();
}

async function addEntry(page: Page, cidr: string) {
  await page.getByLabel(en['security.allowlist.cidr']).fill(cidr);
  await page.getByRole('button', { name: en['security.allowlist.add'] }).click();
}

const entry = (page: Page, cidr: string) =>
  page.getByRole('list', { name: en['security.allowlist.list'] }).getByRole('listitem').filter({ hasText: cidr });

/** The address the server sees this browser at, as the Security page shows it. */
async function myIp(page: Page): Promise<string> {
  const text = (await page.getByText(/^Your address: /).textContent()) ?? '';
  return text.replace('Your address: ', '').trim();
}

/** The entry the server stores for a single address. */
const hostEntry = (ip: string) => `${ip}/${ip.includes(':') ? 128 : 32}`;

test('allowlist change prompts for sudo and succeeds after passkey confirm', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  const warning = page.getByRole('status').filter({ hasText: en['banner.noAllowlist'] });
  await expect(warning).toBeVisible();
  await openSecurity(page);

  await addEntry(page, await myIp(page));
  await expect(sudoDialog(page)).toBeVisible();
  await confirmSudo(page);
  await expect(entry(page, hostEntry(await myIp(page)))).toBeVisible();
  // The list is no longer empty, so the shell's warning goes away.
  await expect(warning).toHaveCount(0);
});

test('sudo expires after 10 minutes', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openSecurity(page);

  await addEntry(page, await myIp(page));
  await confirmSudo(page);
  await expect(entry(page, hostEntry(await myIp(page)))).toBeVisible();

  // Inside the window nothing is asked.
  await addEntry(page, '10.0.0.0/8');
  await expect(entry(page, '10.0.0.0/8')).toBeVisible();
  await expect(sudoDialog(page)).toBeHidden();

  await server.clock.advance(601);
  await addEntry(page, '192.168.0.0/16');
  await expect(sudoDialog(page)).toBeVisible();
  await confirmSudo(page);
  await expect(entry(page, '192.168.0.0/16')).toBeVisible();
});
