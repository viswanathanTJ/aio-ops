// Owned by M1 (contracts §h). Other lanes: do not edit.
// The M1a overview (`/`): tiles, the Resources chart, the M0 Host card, the agent-down banner,
// the disk warning, live polling (hidden tab, background header) and the phone layout.
// Device-agnostic: CI also runs this file at Pixel 7, iPhone 14 and 360 px (m0d-mobile.config.ts).
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { navTo } from '../fixtures/helpers.ts';
import { ensureOwner, signIn } from '../fixtures/owner.ts';
import { observeScenarios } from '../fixtures/scenarios/observe.ts';
import { collectCspViolations, expect, test } from '../fixtures/server.ts';
import {
  expectAxeClean,
  expectCleanCsp,
  rootNearFull,
  scrollWidth,
  smallTargets,
  waitForAgent,
  waitForDisks
} from './m1-helpers.ts';

test.use({ useFakeAgent: true });

const DASH = '—';
const tiles = (page: Page) => page.locator('.tiles');
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** A tile by its label text (the icon's ligature text, e.g. "memory", would match a plain `hasText`). */
const tile = (page: Page, label: string | RegExp) =>
  tiles(page)
    .locator('.tile')
    .filter({ has: page.locator('.label-text', { hasText: typeof label === 'string' ? new RegExp(`^${esc(label)}$`) : label }) });
const resources = (page: Page) => page.locator('section', { has: page.getByRole('heading', { name: en['observe.overview.resources'] }) });

/** The CPU tile shows a number once the first host tick has run (it reads `/proc`, not the agent). */
async function expectLiveCpu(page: Page) {
  // CPU % needs two host ticks (10 s apart) and then a summary poll (every 10 s).
  await expect(tile(page, en['observe.tile.cpu']).locator('.value')).not.toHaveText(DASH, { timeout: 45_000 });
}

test('agent_down_banner_with_tiles', async ({ page, server, agent }) => {
  test.setTimeout(90_000);
  await agent.stop();
  const owner = await ensureOwner(page, server);
  await waitForAgent(page, 'down');
  await signIn(page, owner);

  await expect(page.getByText(en['dashboard.agentDown'])).toBeVisible();
  await expect(page.getByRole('heading', { name: en['dashboard.host.title'], exact: true })).toHaveCount(0);
  // Host tiles come from the server's own /proc sampling, so they still fill in.
  for (const label of [en['observe.tile.cpu'], en['observe.tile.memory'], en['observe.tile.network']]) {
    await expect(tile(page, label)).toBeVisible();
  }
  await expectLiveCpu(page);
  await expect(tile(page, en['observe.tile.memory']).locator('.value')).not.toHaveText(DASH);
});

test('overview_shows_tiles_chart_and_host_card', async ({ page, server, agent }) => {
  test.setTimeout(90_000);
  const csp = await collectCspViolations(page);
  const owner = await ensureOwner(page, server);
  await agent.start();
  await waitForAgent(page, 'up');
  await signIn(page, owner);

  await expect(page.getByRole('heading', { name: en['dashboard.host.title'], exact: true })).toBeVisible();
  await expect(page.getByText('fake-host.example.com')).toBeVisible();
  await expect(page.getByText(en['dashboard.agentDown'])).toHaveCount(0);

  // Four tiles: CPU, Memory, the root disk and Network.
  await expect(tiles(page).locator('.tile')).toHaveCount(4);
  for (const label of [en['observe.tile.cpu'], en['observe.tile.memory'], en['observe.tile.network']]) {
    await expect(tile(page, label)).toBeVisible();
  }
  await expect(tile(page, /^Disk \//)).toBeVisible();
  await expectLiveCpu(page);

  // The Resources chart at its default 24h range reads 1 min rollups.
  const res = resources(page);
  await expect(res.getByRole('img')).toBeVisible();
  await expect(res.locator('.res-note')).toHaveText(en['observe.res.m1']);
  await expect(res.getByRole('radio', { name: en['observe.range.24h'], exact: true })).toHaveAttribute('aria-checked', 'true');
  await res.getByRole('radio', { name: en['observe.range.1h'], exact: true }).click();
  await expect(res.locator('.res-note')).toHaveText(en['observe.res.raw']);

  await page.waitForLoadState('networkidle');
  await expectAxeClean(page, '/');
  expectCleanCsp(csp, '/');
});

test('disk_full_scenario_shows_warning', async ({ page, server, agent, fakeAgent }) => {
  test.setTimeout(150_000);
  const owner = await ensureOwner(page, server);
  await agent.start();
  await fakeAgent.scenario('observe', observeScenarios.diskFull);
  try {
    await signIn(page, owner);
    // The server asks the agent for disks once a minute.
    await waitForDisks(page, rootNearFull);
    const disk = tile(page, 'Disk /');
    // The summary poll (every 10 s) picks the new disk state up.
    await expect(disk.locator('.warn-note')).toHaveText(new RegExp(`${en['observe.disk.nearFull']}$`), { timeout: 20_000 });
    await expect(disk.locator('.warn-note .ms')).toHaveText('warning');
  } finally {
    await fakeAgent.scenario('observe', observeScenarios.default);
  }
});

test('polling_stops_when_hidden', async ({ page, server }) => {
  test.setTimeout(60_000);
  await signIn(page, await ensureOwner(page, server));
  const polls: string[] = [];
  page.on('request', (r) => {
    if (new URL(r.url()).pathname.startsWith('/api/metrics/')) polls.push(r.url());
  });
  await page.waitForResponse((r) => new URL(r.url()).pathname === '/api/metrics/summary');

  // The tab goes hidden: `document.visibilityState` is shadowed and the event fires.
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.waitForTimeout(1000); // a tick already in flight may still land
  const before = polls.length;
  await page.waitForTimeout(12_000); // longer than the 10 s poll interval
  expect(polls.length - before, 'metric requests while hidden').toBe(0);

  // Visible again: one tick at once, then the interval resumes.
  const next = page.waitForRequest((r) => new URL(r.url()).pathname === '/api/metrics/summary', { timeout: 5000 });
  await page.evaluate(() => {
    delete (document as unknown as Record<string, unknown>).visibilityState;
    delete (document as unknown as Record<string, unknown>).hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await next;
});

test.describe('phone width (390 px)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('m1a_mobile_no_overflow', async ({ page, server, agent }) => {
    test.setTimeout(90_000);
    const owner = await ensureOwner(page, server);
    await agent.start();
    await waitForAgent(page, 'up');
    await signIn(page, owner);
    await expect(page.getByRole('heading', { name: en['dashboard.host.title'], exact: true })).toBeVisible();
    await expectLiveCpu(page);
    await expect(resources(page).getByRole('img')).toBeVisible();
    await page.waitForLoadState('networkidle');

    expect(await scrollWidth(page), 'scrollWidth on /').toBeLessThanOrEqual(390);
    const targets = await smallTargets(page);
    // At least the four range buttons of the Resources card.
    expect(targets.checked, 'targets measured on /').toBeGreaterThanOrEqual(4);
    expect(targets.small, 'targets under 44 px on /').toEqual([]);
  });
});

// The 12 h idle timeout needs a 12 h clock jump, which would expire every session on the file's
// shared server, so this runs on a server of its own.
test.describe('session idle', () => {
  test.use({ isolated: true });

  test('background_polls_do_not_extend_idle', async ({ page, server }) => {
    test.setTimeout(90_000);
    const api: { path: string; background: string | undefined }[] = [];
    page.on('request', (r) => {
      const url = new URL(r.url());
      if (url.pathname.startsWith('/api/')) api.push({ path: url.pathname, background: r.headers()['x-aio-background'] });
    });
    const summaryOk = () =>
      page.waitForResponse((r) => new URL(r.url()).pathname === '/api/metrics/summary' && r.status() === 200, {
        timeout: 15_000
      });

    await signIn(page, await ensureOwner(page, server));
    await summaryOk();
    // Recent activity loads once (a user-initiated, foreground read) when it scrolls into view;
    // let that settle before the window in which only polls may run.
    await page.waitForTimeout(2000);

    // 11 h later the session is still within its 12 h idle window, and the polls go on.
    const mark = api.length;
    await server.clock.advance(11 * 3600);
    await summaryOk();
    await summaryOk();
    const window = api.slice(mark);
    expect(window.length, 'requests in the 11 h window').toBeGreaterThan(0);
    // `/api/health` (the layout's 15 s status poll) is public and never reads the session.
    expect(
      window.filter((r) => r.background !== '1' && r.path !== '/api/health'),
      'every request while only polls run carries x-aio-background'
    ).toEqual([]);
    expect(page.url()).not.toContain('/signin');

    // Another 62 min: 12 h 02 min after the last user request. Had the polls kept the session
    // alive, it would be 62 min old now; instead the next navigation lands on sign-in.
    await server.clock.advance(62 * 60);
    try {
      await navTo(page, en['observe.nav.metrics']);
    } catch {
      // A background poll can answer 401 first and leave for sign-in before the click lands.
    }
    await page.waitForURL((url) => url.pathname === '/signin', { timeout: 15_000 });
  });
});
