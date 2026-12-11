import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner, signIn, signOut, type Owner } from '../fixtures/owner.ts';
import { navTo, type CspViolation } from '../fixtures/helpers.ts';
import { collectCspViolations, expect, expectNoThirdPartyRequests, test, type Server } from '../fixtures/server.ts';
import type { VirtualAuthenticator } from '../fixtures/webauthn.ts';
import { mobile } from './m0d-mobile.ts';

// The Vault key lives in its own 0600 file, outside the server's data dir. The server makes the
// Vault from it at start; only the recovery kit is left to do.
const keyDir = mkdtempSync(join(tmpdir(), 'aio-vault-key-'));
const keyFile = join(keyDir, 'unlock.key');
writeFileSync(keyFile, randomBytes(32));
chmodSync(keyFile, 0o600);
test.use({ serverEnv: { AIO_OPS_VAULT_UNLOCK_KEY_FILE: keyFile } });
test.afterAll(() => rmSync(keyDir, { recursive: true, force: true }));

// One server per file, and each test builds on the project and keys of the one before: every
// later test depends on `kit_required_then_add_secret_with_passkey` (the kit, project and first key).
test.describe.configure({ mode: 'serial' });

/** A fresh random value per run: never a literal that looks like a secret. */
const randomValue = () => randomBytes(18).toString('hex');

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];
const isAnnouncerStyleBlock = (v: CspViolation) =>
  v.source === 'event'
    ? v.violatedDirective === 'style-src-attr' && v.blockedURI === 'inline' && v.sourceFile.includes('/_app/immutable/')
    : /^Applying inline style violates/.test(v.sample);

let active: { owner: Owner; auth: VirtualAuthenticator } | null = null;

// The virtual authenticator's sign count moves with every step-up: keep the owner's copy current.
test.afterEach(async () => {
  if (!active) return;
  try {
    active.owner.credentials = await active.auth.credentials();
  } catch {
    // The page is already gone: nothing to refresh.
  }
  active = null;
});

const lockChip = (page: Page) => page.getByRole('button', { name: new RegExp(en['vault.lock.open']) });
const stepUpDialog = (page: Page) => page.getByRole('dialog', { name: en['vault.stepup.title'] });

/** Signs in with a fresh session (so no step-up window is open) and opens the Vault. */
async function open(page: Page, server: Server) {
  const owner = await ensureOwner(page, server);
  // The server allows a burst of 100 requests per address and refills 50 a second. A page load
  // fetches about 35 assets, so back-to-back tests can drain it and get 429s on script chunks:
  // let it refill before the next sign-in.
  await page.waitForTimeout(1500);
  active = { owner, auth: await signIn(page, owner) };
  await navTo(page, en['vault.nav']);
  await expect(lockChip(page)).toBeVisible();
}

/** Answers the secrets step-up dialog with the passkey. */
async function confirmSecrets(page: Page) {
  const dialog = stepUpDialog(page);
  await dialog.getByRole('button', { name: en['vault.stepup.use'] }).click();
  await expect(dialog).toBeHidden();
}

/** Waits until `gone` is hidden, answering the step-up dialog whenever it shows. */
async function untilGone(page: Page, gone: Locator) {
  await expect(async () => {
    if (await stepUpDialog(page).isVisible()) await confirmSecrets(page);
    await expect(gone).toBeHidden({ timeout: 1000 });
  }).toPass({ timeout: 20_000, intervals: [300] });
}

/** Waits until `shown` is visible, answering the step-up dialog whenever it shows. */
async function untilShown(page: Page, shown: Locator) {
  await expect(async () => {
    if (await stepUpDialog(page).isVisible()) await confirmSecrets(page);
    await expect(shown).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 20_000, intervals: [300] });
}

const addDialog = (page: Page) => page.getByRole('dialog', { name: en['vault.add.title'] });
const row = (page: Page, key: string) => page.getByRole('row').filter({ hasText: key });

async function addSecret(page: Page, key: string, value: string, opts: { revealable?: boolean } = {}) {
  await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
  const dialog = addDialog(page);
  await dialog.getByLabel(en['vault.add.key'], { exact: true }).fill(key);
  await dialog.getByLabel(en['vault.add.value'], { exact: true }).fill(value);
  if (opts.revealable) await dialog.getByRole('switch', { name: new RegExp(en['vault.add.revealable']) }).check();
  await dialog.getByRole('button', { name: en['vault.add.save'], exact: true }).click();
  await untilGone(page, dialog);
  await expect(row(page, key)).toBeVisible();
}

/**
 * The Vault has no screen for new projects yet (M3b), so the test makes one through the API: a
 * secrets step-up answered by the virtual authenticator, then the project and a `pre` environment.
 */
async function seedProject(page: Page) {
  await page.evaluate(async () => {
    const ok = async (r: Response) => {
      if (!r.ok) throw new Error(`${r.url}: ${r.status}`);
      return (await r.json()) as Record<string, unknown>;
    };
    const csrf = (await ok(await fetch('/api/session'))).csrf_token as string;
    const post = (url: string, body?: unknown) =>
      fetch(url, {
        method: 'POST',
        headers: { 'x-csrf-token': csrf, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body)
      });
    const start = (await ok(await post('/api/auth/secrets/start'))) as {
      challenge_id: string;
      options: { publicKey: PublicKeyCredentialRequestOptionsJSON };
    };
    const options = PublicKeyCredential.parseRequestOptionsFromJSON(start.options.publicKey);
    const credential = (await navigator.credentials.get({ publicKey: options })) as PublicKeyCredential;
    await ok(
      await post('/api/auth/secrets/finish', {
        challenge_id: start.challenge_id,
        credential: credential.toJSON(),
        with_sudo: false
      })
    );
    await ok(await post('/api/vault/projects', { slug: 'shop', name: 'Shop', kind: 'server_app' }));
    await ok(await post('/api/vault/projects/shop/environments', { slug: 'pre' }));
  });
}

test('kit_required_then_add_secret_with_passkey', async ({ page, server }) => {
  await open(page, server);
  await expect(page.getByText(en['vault.banner.kit.title'])).toBeVisible();
  await expect(lockChip(page)).toContainText(en['vault.lock.kit']);
  // Nothing can be added before the kit is saved.
  await expect(page.getByRole('button', { name: en['vault.bar.add'], exact: true })).toHaveCount(0);

  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: en['vault.banner.kit.button'] }).click();
  await confirmSecrets(page);
  expect((await download).suggestedFilename()).toBe('aio-ops-vault-recovery-kit.txt');
  await expect(page.getByText(en['vault.banner.kit.done'])).toBeVisible();

  await seedProject(page);
  // A new sign-in closes the step-up windows, so the add below must ask for the passkey.
  active!.owner.credentials = await active!.auth.credentials();
  await active!.auth.remove();
  await signOut(page);
  active = { owner: active!.owner, auth: await signIn(page, active!.owner) };
  await navTo(page, en['vault.nav']);
  await expect(page.getByLabel(en['vault.bar.project'])).toBeVisible();
  await expect(lockChip(page)).toContainText(en['vault.lock.unlocked']);

  await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
  const dialog = addDialog(page);
  await dialog.getByLabel(en['vault.add.key'], { exact: true }).fill('PAYMENT_KEY');
  const value = dialog.getByLabel(en['vault.add.value'], { exact: true });
  await expect(value).toHaveAttribute('type', 'password');
  await value.fill(randomValue());
  await dialog.getByRole('button', { name: en['vault.add.save'], exact: true }).click();
  // The passkey dialog is on top of the add dialog.
  await expect(stepUpDialog(page)).toBeVisible();
  await confirmSecrets(page);
  await expect(dialog).toBeHidden();
  await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
  await expect(row(page, 'PAYMENT_KEY').getByText(/^Set · v1 /)).toBeVisible();
});

test('write_only_has_no_reveal', async ({ page, server }) => {
  await open(page, server);
  const payment = row(page, 'PAYMENT_KEY');
  await expect(payment).toBeVisible();
  await expect(payment.getByRole('button', { name: /^Reveal/ })).toHaveCount(0);
  await expect(payment.getByRole('button', { name: new RegExp(en['vault.row.history']) })).toBeVisible();
  // The value is nowhere in the page, even to the Owner.
  await expect(payment.getByText(/^Set · v1 /)).toBeVisible();
});

test('revealable_reveal_30s_and_audited', async ({ page, server }) => {
  await open(page, server);
  const secret = randomValue();
  // Creating a revealable key also needs sudo: one passkey answer covers both. The reveal below needs only the secrets window.
  await addSecret(page, 'REVEAL_ME', secret, { revealable: true });
  const line = row(page, 'REVEAL_ME');
  await expect(line.getByText(secret)).toHaveCount(0);

  await page.clock.install();
  await line.getByRole('button', { name: /^Reveal REVEAL_ME/ }).click();
  await untilShown(page, line.getByText(secret));
  // The revealed value is on screen: the page must still pass axe (no label on the <code>).
  const revealed = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  expect(revealed.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id)).toEqual([]);
  await expect(line.getByText(en['vault.reveal.layer'].replace('{layer}', en['vault.layer.sharedName']))).toBeVisible();
  await page.clock.runFor(29_000);
  await expect(line.getByText(secret)).toBeVisible();
  await page.clock.runFor(2_000);
  await expect(line.getByText(secret)).toHaveCount(0);
  await expect(line.getByRole('button', { name: /^Reveal REVEAL_ME/ })).toBeVisible();

  const audit = await (await page.request.get('/api/audit?limit=200')).text();
  expect(audit).toContain('vault.revealed');
  expect(audit).not.toContain(secret);
});

test('history_restore_makes_new_version', async ({ page, server }) => {
  await open(page, server);
  const payment = row(page, 'PAYMENT_KEY');
  await payment.getByRole('button', { name: new RegExp(`^${en['vault.row.replaceFor'].replace('{key}', 'PAYMENT_KEY')}`) }).click();
  const replace = page.getByRole('dialog', { name: en['vault.replace.title'] });
  await replace.getByLabel(en['vault.add.value'], { exact: true }).fill(randomValue());
  await replace.getByRole('button', { name: en['vault.add.save'], exact: true }).click();
  await untilGone(page, replace);
  await expect(payment.getByText(/^Set · v2 /)).toBeVisible();

  await payment.getByRole('button', { name: en['vault.row.historyFor'].replace('{key}', 'PAYMENT_KEY') }).click();
  const history = page.getByRole('dialog', { name: en['vault.history.title'].replace('{key}', 'PAYMENT_KEY') });
  await expect(history.getByText(/^v2\b/)).toBeVisible();
  await expect(history.getByText(/^v1\b/)).toBeVisible();
  await history.getByRole('button', { name: en['vault.history.restoreFor'].replace('{n}', '1') }).click();
  await untilShown(page, history.getByText(en['vault.history.restoredFrom'].replace('{n}', '1'), { exact: false }));
  await expect(history.getByText(/^v3\b/)).toBeVisible();
  await history.getByRole('button', { name: en['vault.history.close'] }).click();
  await expect(history).toBeHidden();
  await expect(payment.getByText(/^Set · v3 /)).toBeVisible();
});

test('import_with_pre_prefix', async ({ page, server }) => {
  await open(page, server);
  await page.getByRole('button', { name: en['vault.bar.import'], exact: true }).click();
  const dialog = page.getByRole('dialog', { name: en['vault.import.title'] });
  const token = randomValue();
  await dialog
    .getByLabel(en['vault.import.pasteLabel'])
    .fill(`SERVICE_URL=https://ops.example.com\nPRE_SERVICE_URL=https://pre.example.com\nSERVICE_TOKEN=${token}\n`);
  await dialog.getByLabel(`${en['vault.import.prefix']} 1`).fill('PRE_');
  await dialog.getByLabel(`${en['vault.import.prefixEnv']} 1`).fill('pre');
  await dialog.getByRole('button', { name: en['vault.import.preview'], exact: true }).click();
  const preview = dialog.getByRole('table', { name: en['vault.import.previewTitle'] });
  await untilShown(page, preview);
  // Keys, classes and layers; never a value.
  await expect(preview.getByRole('row').filter({ hasText: 'SERVICE_URL' })).toHaveCount(2);
  await expect(preview.getByRole('row').filter({ hasText: 'SERVICE_URL' }).filter({ hasText: 'pre' })).toHaveCount(1);
  await expect(dialog.getByText(token)).toHaveCount(0);
  await expect(dialog.getByText(en['vault.import.note'])).toBeVisible();

  await dialog.getByRole('button', { name: en['vault.import.go'], exact: true }).click();
  await untilGone(page, dialog);
  const urlRow = row(page, 'SERVICE_URL');
  await expect(urlRow).toBeVisible();
  // Shared and `pre` hold a version each.
  await expect(urlRow.getByText(/^Set · v1 /)).toHaveCount(2);
  await expect(row(page, 'SERVICE_TOKEN')).toBeVisible();
});

test('exposure_select_explains_server_only', async ({ page, server }) => {
  await open(page, server);
  await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
  const dialog = addDialog(page);
  await expect(dialog.getByText(en['vault.add.exposure.serverHelp'])).toBeVisible();
  await dialog.getByLabel(en['vault.add.exposure']).selectOption('public');
  await expect(dialog.getByText(en['vault.add.exposure.publicHelp'])).toBeVisible();
  await dialog.getByRole('button', { name: en['vault.add.cancel'] }).click();
  await expect(dialog).toBeHidden();
});

test('axe_passes', async ({ page, server }) => {
  await open(page, server);
  await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
  const found: string[] = [];
  const scan = async (label: string) => {
    const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
    for (const v of violations) {
      if (v.impact === 'serious' || v.impact === 'critical') {
        found.push(
          `${label}: ${v.id} (${v.impact}): ${v.help} [${v.nodes.map((n) => `${n.target.join(' ')} ${n.any.map((c) => c.message).join('; ')}`).join(' | ')}]`
        );
      }
    }
  };
  await scan('vault');

  await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
  await scan('add dialog');
  await page.getByRole('button', { name: en['vault.add.cancel'] }).click();

  await page.getByRole('button', { name: en['vault.bar.import'], exact: true }).click();
  await scan('import dialog');
  await page.getByRole('button', { name: en['vault.import.cancel'] }).click();

  await row(page, 'PAYMENT_KEY').getByRole('button', { name: new RegExp(en['vault.row.history']) }).click();
  await expect(page.getByRole('dialog', { name: en['vault.history.title'].replace('{key}', 'PAYMENT_KEY') })).toBeVisible();
  await scan('history dialog');
  await page.getByRole('button', { name: en['vault.history.close'] }).click();

  await lockChip(page).click();
  await expect(page.getByRole('dialog', { name: en['vault.lockPanel.titleOk'] })).toBeVisible();
  await scan('lock panel');
  expect(found).toEqual([]);
});

test('no_csp_violations', async ({ page, server }) => {
  expectNoThirdPartyRequests(page);
  const csp = await collectCspViolations(page);
  await open(page, server);
  await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
  for (const [button, dialogName, close] of [
    [en['vault.bar.add'], en['vault.add.title'], en['vault.add.cancel']],
    [en['vault.bar.import'], en['vault.import.title'], en['vault.import.cancel']]
  ] as const) {
    await page.getByRole('button', { name: button, exact: true }).click();
    await expect(page.getByRole('dialog', { name: dialogName })).toBeVisible();
    await page.getByRole('button', { name: close }).click();
    await expect(page.getByRole('dialog', { name: dialogName })).toBeHidden();
  }
  await lockChip(page).click();
  await expect(page.getByRole('dialog', { name: en['vault.lockPanel.titleOk'] })).toBeVisible();
  await page.getByRole('button', { name: en['vault.lockPanel.close'] }).click();
  expect(csp.all().filter((v) => !isAnnouncerStyleBlock(v)), 'CSP violations').toEqual([]);
  expect(csp.unexpectedInlineStyles(), 'inline styles other than the route announcer').toEqual([]);
});

// ---- Phones --------------------------------------------------------------------------------

const phones = [
  { label: 'Pixel 7', tag: 'PIXEL', use: mobile('Pixel 7') },
  { label: 'iPhone 14', tag: 'IPHONE', use: mobile('iPhone 14') },
  { label: '390 px', tag: 'NARROW', use: { viewport: { width: 390, height: 844 } } }
];

for (const phone of phones) {
  test.describe(phone.label, () => {
    test.use(phone.use);

    test('phone_add_secret_sheet_and_stepup', async ({ page, server }) => {
      await open(page, server);
      await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
      const dialog = addDialog(page);
      await expect(dialog).toBeVisible();
      // A bottom sheet: its lower edge is the bottom of the viewport.
      await expect
        .poll(async () => {
          const box = await dialog.boundingBox();
          const height = await page.evaluate(() => window.innerHeight);
          return box ? Math.abs(box.y + box.height - height) : 9999;
        })
        .toBeLessThanOrEqual(1);
      await dialog.getByLabel(en['vault.add.key'], { exact: true }).fill(`PHONE_${phone.tag}_KEY`);
      await dialog.getByLabel(en['vault.add.value'], { exact: true }).fill(randomValue());
      await dialog.getByRole('button', { name: en['vault.add.save'], exact: true }).click();
      const stepUp = stepUpDialog(page);
      await expect(stepUp).toBeVisible();
      // The passkey dialog is on top: its middle is not covered by the add dialog (the sheet
      // slides in, so poll until it has arrived).
      await expect
        .poll(() =>
          page.evaluate(() => {
            const d = document.querySelector('dialog.stepup');
            if (!d) return false;
            const r = d.getBoundingClientRect();
            const el = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
            return el !== null && d.contains(el);
          })
        )
        .toBe(true);
      await confirmSecrets(page);
      await expect(dialog).toBeHidden();
      await expect(row(page, `PHONE_${phone.tag}_KEY`)).toBeVisible();
    });

    test('phone_no_horizontal_scroll', async ({ page, server }) => {
      await open(page, server);
      await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
      const width = page.viewportSize()!.width;
      const scrollWidth = () => page.evaluate(() => document.documentElement.scrollWidth);
      expect(await scrollWidth()).toBeLessThanOrEqual(width);
      await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
      await expect(addDialog(page)).toBeVisible();
      expect(await scrollWidth()).toBeLessThanOrEqual(width);
    });

    test('phone_table_stacks', async ({ page, server }) => {
      await open(page, server);
      await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
      const cells = page.getByRole('table', { name: en['vault.table.label'] }).locator('tbody td');
      await expect(cells.first()).toHaveAttribute('data-label', en['vault.col.key']);
      const labels = await cells.evaluateAll((tds) => tds.map((td) => td.getAttribute('data-label')));
      expect(labels).toContain(en['vault.col.shared']);
      expect(labels).toContain('pre');
      expect(await cells.first().evaluate((td) => getComputedStyle(td).display)).not.toBe('table-cell');
    });

    test('phone_targets_44px', async ({ page, server }) => {
      await open(page, server);
      await expect(row(page, 'PAYMENT_KEY')).toBeVisible();
      const small: string[] = [];
      const measure = async (scope: string) => {
        const out = await page.evaluate((sel) => {
          const found: string[] = [];
          let checked = 0;
          for (const el of document.querySelectorAll<HTMLElement>(`${sel} button, ${sel} select, ${sel} textarea, ${sel} input:not([type=checkbox]):not([type=file])`)) {
            if (el.closest('p')) continue;
            const r = el.getBoundingClientRect();
            if (r.width === 0 || r.height === 0 || getComputedStyle(el).visibility === 'hidden') continue;
            checked++;
            if (r.height < 43.5 || r.width < 43.5) {
              found.push(`${el.tagName.toLowerCase()}.${el.className} "${(el.textContent ?? '').trim().slice(0, 30)}" ${r.width.toFixed(1)}x${r.height.toFixed(1)}`);
            }
          }
          return { checked, found };
        }, scope);
        expect(out.checked, `controls measured in ${scope}`).toBeGreaterThan(2);
        for (const s of out.found) small.push(`${scope}: ${s}`);
      };
      await measure('main');
      await page.getByRole('button', { name: en['vault.bar.import'], exact: true }).click();
      await expect(page.getByRole('dialog', { name: en['vault.import.title'] })).toBeVisible();
      await measure('dialog[open]');
      await page.getByRole('button', { name: en['vault.import.cancel'] }).click();
      expect(small, 'targets under 44px').toEqual([]);
    });

    test('reduced_motion_dialog_transition_le_1ms', async ({ page, server }) => {
      await open(page, server);
      await page.emulateMedia({ reducedMotion: 'reduce' });
      await page.getByRole('button', { name: en['vault.bar.add'], exact: true }).click();
      const dialog = addDialog(page);
      await expect(dialog).toBeVisible();
      const durations = await dialog.evaluate((el) => {
        const s = getComputedStyle(el);
        return `${s.transitionDuration},${s.animationDuration}`;
      });
      const seconds = durations.split(',').map((d) => Number.parseFloat(d.trim()));
      expect(seconds.length).toBeGreaterThan(0);
      for (const s of seconds) expect(s, `duration "${durations}"`).toBeLessThanOrEqual(0.001);
    });
  });
}
