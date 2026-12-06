import type { Download, Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { en } from '../../web/src/lib/i18n/en.ts';
import { acceptInvite, createInvite } from '../fixtures/invite.ts';
import { confirmSudo, ensureOwner, signIn, sudoUntil } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { templateRegex } from '../fixtures/helpers.ts';
import { tamperAuditRow } from '../fixtures/tamper.ts';

// Step-up with the passkey moves its sign count, and the log is account state: each test gets its own server.
test.use({ isolated: true });

// The same header the server and the CLI write (`CSV_HEADER` in crates/audit/src/export.rs).
const CSV_HEADER = 'seq,ts,actor_kind,actor_id,ip,user_agent,action,target,summary,result,prev_hash,hash';

const nav = (page: Page) => page.getByRole('navigation', { name: en['nav.label'] });
const table = (page: Page) => page.getByRole('table', { name: en['audit.list'] });
const openAudit = async (page: Page) => {
  await nav(page).getByRole('link', { name: en['nav.audit'] }).click();
  await expect(table(page)).toBeVisible();
};
const rowsOf = (page: Page, label: string) => table(page).getByRole('row').filter({ hasText: label });

/**
 * Clicks an export button and resolves to the download. `sudo` says whether the step-up dialog
 * must come (the first export after signing in) or must not (the window it opened is still live).
 */
async function exportAs(
  page: Page,
  name: string,
  sudo: boolean
): Promise<{ download: Download; text: string }> {
  const sudoDialog = page.getByRole('dialog', { name: en['sudo.title'] });
  const downloading = page.waitForEvent('download');
  // If an assertion below fails first, the wait times out later: that must not be an unhandled rejection.
  downloading.catch(() => undefined);
  await page.getByRole('button', { name }).click();
  if (sudo) {
    await expect(sudoDialog).toBeVisible();
    await confirmSudo(page);
  }
  const download = await downloading;
  if (!sudo) await expect(sudoDialog).toBeHidden();
  return { download, text: await readFile(await download.path(), 'utf8') };
}

test('actions taken in the panel appear in the audit log', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await nav(page).getByRole('link', { name: en['nav.security'] }).click();
  await page.getByLabel(en['security.allowlist.cidr']).fill('127.0.0.1');
  await page.getByRole('button', { name: en['security.allowlist.add'] }).click();
  await sudoUntil(page, () =>
    expect(page.getByRole('list', { name: en['security.allowlist.list'] }).getByRole('listitem').filter({ hasText: '127.0.0.1/32' })).toBeVisible({ timeout: 1000 })
  );
  await createInvite(page, 'viewer');

  await openAudit(page);
  for (const action of ['auth.signin', 'allowlist.added', 'invite.created'] as const) {
    const row = rowsOf(page, en[`audit.action.${action}`]).filter({ hasText: action }).first();
    await expect(row, action).toBeVisible();
    await expect(row.getByRole('cell').nth(2)).toHaveText('owner');
  }
});

test('an operator can read the audit log', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const olive = await acceptInvite(browser, server, await createInvite(page, 'operator'), { username: 'olive', method: 'passkey' });
  try {
    await openAudit(olive.page);
    await expect(rowsOf(olive.page, en['audit.action.invite.accepted']).first()).toBeVisible();
    await expect(olive.page.getByRole('status').filter({ hasText: templateRegex(en['audit.verify.ok']) })).toBeVisible();
    await expect(olive.page.getByRole('button', { name: en['audit.export.csv'] })).toBeVisible();
  } finally {
    await olive.context.close();
  }
});

test('export CSV and JSON ask for sudo and download the log', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openAudit(page);

  const csv = await exportAs(page, en['audit.export.csv'], true);
  expect(csv.download.suggestedFilename()).toMatch(/^aio-ops-audit-\d{8}T\d{6}Z\.csv$/);
  expect(csv.text.split('\r\n')[0]).toBe(CSV_HEADER);

  const json = await exportAs(page, en['audit.export.json'], false);
  expect(json.download.suggestedFilename()).toMatch(/^aio-ops-audit-\d{8}T\d{6}Z\.json$/);
  const entries = JSON.parse(json.text) as Array<{ action: string }>;
  expect(entries.at(-1)?.action).toBe('audit.exported');
});

test('export with the Sign-in chip only contains auth rows', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openAudit(page);
  await page.getByRole('button', { name: en['audit.cat.signin'] }).click();
  await expect(page.getByRole('button', { name: en['audit.cat.signin'] })).toHaveAttribute('aria-pressed', 'true');
  await expect(rowsOf(page, en['audit.action.allowlist.added'])).toHaveCount(0);

  const { text } = await exportAs(page, en['audit.export.json'], true);
  const entries = JSON.parse(text) as Array<{ action: string }>;
  expect(entries.length).toBeGreaterThan(0);
  expect(entries.filter((e) => !e.action.startsWith('auth.')).map((e) => e.action)).toEqual([]);
});

test('cli audit verify passes on an untouched log', async ({ page, server }) => {
  await ensureOwner(page, server);
  const res = await server.cli(['audit', 'verify']);
  expect(res.code, res.stdout + res.stderr).toBe(0);
  expect(res.stdout).toContain('Audit chain intact');
});

test.describe('tampering', () => {
  test('tampering is reported in the UI and the CLI', async ({ page, server }) => {
    await signIn(page, await ensureOwner(page, server));
    const res = await page.request.get('/api/audit?limit=200');
    expect(res.status()).toBe(200);
    const { entries } = (await res.json()) as { entries: Array<{ seq: number }> };
    expect(entries.length).toBeGreaterThan(2);
    const seq = entries[Math.floor(entries.length / 2)].seq;

    tamperAuditRow(server.dataDir, seq);

    await page.goto('/audit');
    const banner = page.getByRole('alert').filter({ hasText: `#${seq}` });
    await expect(banner).toBeVisible();
    await expect(banner).toContainText(en['audit.verify.broken'].replace('{seq}', String(seq)));

    const cli = await server.cli(['audit', 'verify']);
    expect(cli.code, cli.stdout).toBe(1);
    expect(cli.stderr).toContain(`#${seq}`);
  });
});
