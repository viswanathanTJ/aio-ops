import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import type { CspViolation } from '../fixtures/helpers.ts';
import { ensureOwner, signIn } from '../fixtures/owner.ts';
import { collectCspViolations, expect, expectNoThirdPartyRequests, test, type Server } from '../fixtures/server.ts';

// Tests must not depend on state left by earlier tests in the file: after a failure Playwright
// restarts the worker and the next test gets a fresh server. Each test sets up what it needs:
// `ensureOwner` runs the setup wizard on a fresh server (and is a no-op after that), `signIn` signs in.

async function signedIn(page: Page, server: Server) {
  await signIn(page, await ensureOwner(page, server));
}

const AGENT_DOWN = en['dashboard.agentDown'];
const nav = (page: Page) => page.getByRole('navigation', { name: en['nav.label'] });
const hostHeading = (page: Page) => page.getByRole('heading', { name: en['dashboard.host.title'], exact: true });

/** The server pings the agent every 5 s, so health lags an agent start/stop by up to that long. */
async function openDashboard(page: Page, state: 'agent-down' | 'agent-up') {
  await expect(async () => {
    await page.goto('/');
    if (state === 'agent-up') await expect(hostHeading(page)).toBeVisible({ timeout: 1000 });
    else await expect(page.getByText(AGENT_DOWN)).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 12_000, intervals: [500] });
}

test('dashboard shows agent down banner, then host after agent starts', async ({ page, agent, server }) => {
  await signedIn(page, server);
  await agent.stop();
  await page.goto('/');
  // Exact title: the stub UI used when the web build is missing is "AIO Ops (UI not built)".
  await expect(page).toHaveTitle('AIO Ops');
  await expect(page.getByText(AGENT_DOWN)).toBeVisible();

  await agent.start();
  await openDashboard(page, 'agent-up');
  await expect(page.getByText(en['dashboard.host.hostname'])).toBeVisible();
  await expect(page.getByText(AGENT_DOWN)).toHaveCount(0);
});

test('deep link reload serves the app', async ({ page, server }) => {
  await signedIn(page, server);
  const res = await page.goto('/some/deep/link');
  expect(res?.status()).toBe(200);
  await expect(nav(page)).toBeVisible();
});

test('no third-party requests and no CSP violations', async ({ page, agent, server }) => {
  await signedIn(page, server);
  await agent.stop();
  expectNoThirdPartyRequests(page);
  const csp = await collectCspViolations(page);
  await page.goto('/');
  await expect(nav(page)).toBeVisible();
  // The announcer is created on hydration; sampling before that would test nothing.
  await page.locator('#svelte-announcer').waitFor({ state: 'attached' });
  await page.waitForLoadState('networkidle');

  // Known, accepted exception: SvelteKit builds its route announcer from an HTML string with an
  // inline `style` attribute, which `style-src 'self'` blocks (Chromium reports it as a
  // `style-src-attr` violation plus a console error). `m3.css` reproduces those declarations in
  // an external `#svelte-announcer` rule, so nothing visible changes. The exception is accepted
  // only if the announcer is demonstrably the sole element carrying an inline style and is
  // visually hidden. The violation must be present exactly once: if it disappears (SvelteKit
  // fixed it upstream) this test fails so the exception gets removed. Any other violation fails.
  const isAnnouncerStyleBlock = (v: CspViolation) =>
    v.source === 'event'
      ? v.violatedDirective.startsWith('style-src') && v.blockedURI === 'inline'
      : /^Applying inline style violates/.test(v.sample);
  const announcerEvents = () => csp.all().filter((v) => v.source === 'event' && isAnnouncerStyleBlock(v));
  await expect
    .poll(announcerEvents, {
      message:
        'expected exactly one style-src violation for the SvelteKit announcer; if it is gone, ' +
        'remove the announcer exception from this test (and the #svelte-announcer rule if unneeded)',
      timeout: 3000
    })
    .toHaveLength(1);

  const inlineStyled = await page.$$eval('[style]', (els) => els.map((e) => e.id));
  expect(inlineStyled, 'only the announcer may carry a (blocked) inline style').toEqual(['svelte-announcer']);
  const box = await page.locator('#svelte-announcer').boundingBox();
  expect(box, 'announcer is rendered').not.toBeNull();
  expect(box!.width).toBeLessThanOrEqual(1);
  expect(box!.height).toBeLessThanOrEqual(1);
  await expect(page.locator('#svelte-announcer')).toHaveCSS('clip-path', 'inset(50%)');

  expect(csp.all().filter((v) => !isAnnouncerStyleBlock(v))).toEqual([]);
});

for (const scheme of ['light', 'dark'] as const) {
  for (const state of ['agent-down', 'agent-up'] as const) {
    test(`accessibility (${scheme}, ${state})`, async ({ page, agent, server }) => {
      await signedIn(page, server);
      if (state === 'agent-up') await agent.start();
      else await agent.stop();
      await page.emulateMedia({ colorScheme: scheme });
      await openDashboard(page, state);
      await expect(nav(page)).toBeVisible();
      await page.waitForLoadState('networkidle');
      const { violations } = await new AxeBuilder({ page }).analyze();
      const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
      expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
    });
  }
}
