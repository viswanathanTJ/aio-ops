// Owned by M1 (contracts §h). Other lanes: do not edit.
// The M1a metrics page (`/metrics`): host charts, the range segment and its resolution caption,
// the disk table (stacked under 760 px, near-full warning), the owner-only retention card with its
// step-up and audit row, reduced motion and the phone layout.
// Device-agnostic: CI also runs this file at Pixel 7, iPhone 14 and 360 px (m0d-mobile.config.ts).
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { navTo } from '../fixtures/helpers.ts';
import { acceptInvite, createInvite } from '../fixtures/invite.ts';
import { ensureOwner, signIn, sudoThen } from '../fixtures/owner.ts';
import { observeScenarios } from '../fixtures/scenarios/observe.ts';
import { collectCspViolations, expect, test } from '../fixtures/server.ts';
import {
  expectAxeClean,
  expectCleanCsp,
  hasRootDisk,
  rootNearFull,
  scrollWidth,
  smallTargets,
  waitForDisks
} from './m1-helpers.ts';

test.use({ useFakeAgent: true });

const CHART_TITLES = [en['observe.metrics.cpu'], en['observe.metrics.memory'], en['observe.metrics.network'], en['observe.metrics.diskio']];

const diskCard = (page: Page) => page.locator('section', { has: page.getByRole('heading', { name: en['observe.disk.title'] }) });
const diskRow = (page: Page, mount: string) =>
  diskCard(page).getByRole('row').filter({ has: page.locator('.mount', { hasText: new RegExp(`^${mount.replace(/\//g, '\\/')}$`) }) });
const caption = (page: Page) => page.locator('.bar .res > span').first();
const range = (page: Page, label: string) =>
  page.getByRole('radiogroup', { name: en['observe.range.label'] }).getByRole('radio', { name: label, exact: true });
const retentionToggle = (page: Page) => page.getByRole('button', { name: en['observe.retention.title'] });

async function openMetrics(page: Page) {
  await navTo(page, en['observe.nav.metrics']);
  await page.waitForURL((url) => url.pathname === '/metrics');
  await expect(page.getByRole('heading', { name: en['observe.disk.title'] })).toBeVisible();
}

/** The disk table is under 760 px a list of cards: block rows with each cell labelled by `::before`. */
async function expectStackedDiskTable(page: Page) {
  const cell = diskRow(page, '/').locator('td').nth(1);
  await expect(cell).toHaveAttribute('data-label', en['observe.disk.used']);
  const layout = await cell.evaluate((td) => ({
    display: getComputedStyle(td).display,
    before: getComputedStyle(td, '::before').content,
    row: getComputedStyle(td.parentElement!).display
  }));
  expect(layout.display).not.toBe('table-cell');
  expect(layout.row).toBe('block');
  expect(layout.before).toBe(`"${en['observe.disk.used']}"`);
}

test('metrics_page_charts_and_disks', async ({ page, server, agent }) => {
  test.setTimeout(150_000);
  const csp = await collectCspViolations(page);
  const owner = await ensureOwner(page, server);
  await agent.start();
  await signIn(page, owner);
  // `/` must be the default scenario's (not a cached disk_full answer, which is over 90 % used).
  await waitForDisks(
    page,
    (d) => hasRootDisk(d) && d.some((x) => x.mount === '/mnt/data') && d.some((x) => x.mount === '/' && x.used_pct < 90)
  );
  await openMetrics(page);

  for (const title of CHART_TITLES) {
    await expect(page.getByRole('heading', { name: title, exact: true })).toBeVisible();
  }
  // Each of the four cards draws a chart once the first series answer lands.
  await expect(page.getByRole('img')).toHaveCount(4, { timeout: 15_000 });
  await expect(caption(page)).toHaveText(en['observe.res.m1']);

  // Both mounts of the fake agent's default scenario.
  await expect(diskRow(page, '/')).toBeVisible();
  await expect(diskRow(page, '/mnt/data')).toBeVisible();
  await expect(diskCard(page).getByRole('progressbar')).toHaveCount(2);
  await expect(diskRow(page, '/').getByRole('progressbar')).toHaveAttribute('aria-valuenow', String(58e9));
  await expect(diskRow(page, '/mnt/data').getByRole('progressbar')).toHaveAttribute('aria-valuenow', String(84e9));

  // Phones (under 760 px) stack the table into cards.
  if ((page.viewportSize()?.width ?? 1280) < 760) await expectStackedDiskTable(page);

  await page.waitForLoadState('networkidle');
  await expectAxeClean(page, '/metrics');
  expectCleanCsp(csp, '/metrics');
});

test('disk_table_flags_near_full', async ({ page, server, agent, fakeAgent }) => {
  test.setTimeout(150_000);
  const owner = await ensureOwner(page, server);
  await agent.start();
  await fakeAgent.scenario('observe', observeScenarios.diskFull);
  try {
    await signIn(page, owner);
    await waitForDisks(page, rootNearFull);
    await openMetrics(page);
    const root = diskRow(page, '/');
    await expect(root).toBeVisible();
    // An icon plus text, not colour alone.
    const pill = root.locator('.warn-pill');
    await expect(pill).toHaveText(new RegExp(`${en['observe.disk.nearFull']}$`));
    await expect(pill.locator('.ms')).toHaveText('warning');
  } finally {
    await fakeAgent.scenario('observe', observeScenarios.default);
  }
});

test('range_switch_changes_resolution_caption', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openMetrics(page);
  await expect(range(page, en['observe.range.24h'])).toHaveAttribute('aria-checked', 'true');
  await expect(caption(page)).toHaveText(en['observe.res.m1']);

  const steps: [string, string][] = [
    [en['observe.range.1h'], en['observe.res.raw']],
    [en['observe.range.7d'], en['observe.res.m1']],
    [en['observe.range.30d'], en['observe.res.h1']],
    [en['observe.range.24h'], en['observe.res.m1']]
  ];
  for (const [label, res] of steps) {
    await range(page, label).click();
    await expect(range(page, label)).toHaveAttribute('aria-checked', 'true');
    await expect(caption(page)).toHaveText(res);
    // Only the 1h range refreshes live, and says so.
    await expect(page.getByText(en['observe.live.autoRefresh'])).toHaveCount(label === en['observe.range.1h'] ? 1 : 0);
  }
});

test('reduced_motion_charts_static', async ({ page, server }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await signIn(page, await ensureOwner(page, server));
  await openMetrics(page);
  const series = page.locator('svg .series');
  await expect(series.first()).toBeAttached({ timeout: 15_000 });
  const durations = await series.evaluateAll((els) =>
    els.map((el) => {
      const s = getComputedStyle(el);
      return Math.max(...s.animationDuration.split(',').map((d) => (d.trim().endsWith('ms') ? parseFloat(d) : parseFloat(d) * 1000)));
    })
  );
  expect(durations.length).toBeGreaterThan(0);
  for (const ms of durations) expect(ms).toBeLessThanOrEqual(1);
});

test('owner_changes_retention_with_sudo', async ({ page, server }) => {
  const owner = await ensureOwner(page, server);
  const auth = await signIn(page, owner);
  await openMetrics(page);

  const toggle = retentionToggle(page);
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  // The defaults, read when the card first opens.
  const raw = page.getByLabel(en['observe.retention.raw']);
  const m1 = page.getByLabel(en['observe.retention.m1']);
  const h1 = page.getByLabel(en['observe.retention.h1']);
  await expect(raw).toHaveValue('24');
  await expect(m1).toHaveValue('7');
  await expect(h1).toHaveValue('90');

  // Out of range: refused in the form, nothing sent.
  await raw.fill('0');
  await page.getByRole('button', { name: en['observe.retention.save'], exact: true }).click();
  await expect(page.getByText(en['observe.retention.range'].replace('{min}', '1').replace('{max}', '72'))).toBeVisible();
  await expect(raw).toBeFocused();

  // Values at or above the defaults, so later range captions keep the same resolution.
  await raw.fill('48');
  await m1.fill('14');
  await h1.fill('180');
  await page.getByRole('button', { name: en['observe.retention.save'], exact: true }).click();
  await sudoThen(page, page.getByText(en['observe.retention.saved']));
  // A step-up raises the passkey's sign count; the next sign-in must carry it.
  owner.credentials = await auth.credentials();

  const saved = await page.request.get('/api/settings/metrics');
  expect(await saved.json()).toEqual({ raw_h: 48, m1_d: 14, h1_d: 180 });

  await navTo(page, en['nav.audit']);
  await page.waitForURL((url) => url.pathname === '/audit');
  await expect(page.locator('code', { hasText: /^settings\.metrics_updated$/ }).first()).toBeVisible();
});

test('viewer_sees_no_retention_card', async ({ page, server, browser }) => {
  test.setTimeout(90_000);
  const owner = await ensureOwner(page, server);
  const auth = await signIn(page, owner);
  // The owner sees the card.
  await openMetrics(page);
  await expect(retentionToggle(page)).toBeVisible();

  const link = await createInvite(page, 'viewer');
  owner.credentials = await auth.credentials();
  // The owner's sign-in, metrics page and Users page share the per-IP request budget (burst 100,
  // 50/s, static assets included) with the invitee's browser: let it refill first.
  await page.waitForTimeout(2000);
  const viewer = await acceptInvite(browser, server, link, { username: 'viewer', method: 'passkey' });
  try {
    await openMetrics(viewer.page);
    // Wait for the page's data so the check is not made on a half-rendered page.
    await expect(viewer.page.getByRole('img').first()).toBeVisible({ timeout: 15_000 });
    await expect(retentionToggle(viewer.page)).toHaveCount(0);
    await expect(viewer.page.getByText(en['observe.retention.title'])).toHaveCount(0);
  } finally {
    await viewer.context.close();
  }
});

test.describe('phone width (390 px)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('metrics_no_overflow_and_stacked_disks', async ({ page, server, agent }) => {
    test.setTimeout(150_000);
    const owner = await ensureOwner(page, server);
    await agent.start();
    await signIn(page, owner);
    await waitForDisks(page, hasRootDisk);
    await openMetrics(page);
    await expect(diskRow(page, '/')).toBeVisible();
    await expect(page.getByRole('img').first()).toBeVisible({ timeout: 15_000 });
    await page.waitForLoadState('networkidle');

    expect(await scrollWidth(page), 'scrollWidth on /metrics').toBeLessThanOrEqual(390);
    await expectStackedDiskTable(page);
    const targets = await smallTargets(page);
    // The four range buttons, plus the retention toggle for the owner.
    expect(targets.checked, 'targets measured on /metrics').toBeGreaterThanOrEqual(5);
    expect(targets.small, 'targets under 44 px on /metrics').toEqual([]);

    // Open, the retention form fits too.
    await retentionToggle(page).click();
    await expect(page.getByLabel(en['observe.retention.raw'])).toBeVisible();
    expect(await scrollWidth(page), 'scrollWidth with the retention form open').toBeLessThanOrEqual(390);
    expect((await smallTargets(page)).small, 'targets under 44 px with the form open').toEqual([]);
  });
});
