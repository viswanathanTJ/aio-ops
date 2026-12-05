import AxeBuilder from '@axe-core/playwright';
import type { CspViolation } from '../fixtures/helpers.ts';
import { collectCspViolations, expect, expectNoThirdPartyRequests, test } from '../fixtures/server.ts';

// Text of `dashboard.agentDown` in web/src/lib/i18n/en.ts.
const AGENT_DOWN = "The agent isn't running. Host details are unavailable.";

test('dashboard shows agent down banner, then host after agent starts', async ({ page, agent }) => {
  await page.goto('/');
  // Exact title: the stub UI used when the web build is missing is "AIO Ops (UI not built)".
  await expect(page).toHaveTitle('AIO Ops');
  await expect(page.getByText(AGENT_DOWN)).toBeVisible();

  await agent.start();
  // The server pings the agent every 5 s, so health flips to "up" shortly after.
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Host', exact: true })).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 10_000, intervals: [500] });
  await expect(page.getByText('Hostname')).toBeVisible();
  await expect(page.getByText(AGENT_DOWN)).toHaveCount(0);
});

test('deep link reload serves the app', async ({ page }) => {
  const res = await page.goto('/some/deep/link');
  expect(res?.status()).toBe(200);
  await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
});

test('no third-party requests and no CSP violations', async ({ page }) => {
  const assertNoThirdParty = expectNoThirdPartyRequests(page);
  const csp = await collectCspViolations(page);
  await page.goto('/');
  await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
  await page.waitForLoadState('networkidle');
  assertNoThirdParty();

  // Known, accepted exception: SvelteKit builds its route announcer from an HTML string with an
  // inline `style` attribute, which `style-src 'self'` blocks (Chromium reports it as a
  // `style-src-attr` violation plus a console error). `m3.css` reproduces those declarations in
  // an external `#svelte-announcer` rule, so nothing visible changes. The exception is accepted
  // only if the announcer is demonstrably the sole element carrying an inline style and is
  // visually hidden; any other violation fails the test.
  const isAnnouncerStyleBlock = (v: CspViolation) =>
    v.source === 'event'
      ? v.violatedDirective.startsWith('style-src') && v.blockedURI === 'inline'
      : /^Applying inline style violates/.test(v.sample);
  const styleBlocks = csp.all().filter(isAnnouncerStyleBlock);
  const unexpected = csp.all().filter((v) => !isAnnouncerStyleBlock(v));
  if (styleBlocks.length > 0) {
    const inlineStyled = await page.$$eval('[style]', (els) => els.map((e) => e.id));
    expect(inlineStyled, 'only the announcer may carry a (blocked) inline style').toEqual(['svelte-announcer']);
    const box = await page.locator('#svelte-announcer').boundingBox();
    expect(box, 'announcer is rendered').not.toBeNull();
    expect(box!.width).toBeLessThanOrEqual(1);
    expect(box!.height).toBeLessThanOrEqual(1);
    await expect(page.locator('#svelte-announcer')).toHaveCSS('clip-path', 'inset(50%)');
    // One blocked attribute, reported once as an event and once as a console error.
    expect(styleBlocks.filter((v) => v.source === 'event')).toHaveLength(1);
  }
  expect(unexpected).toEqual([]);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`accessibility (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/');
    await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
    await page.waitForLoadState('networkidle');
    const { violations } = await new AxeBuilder({ page }).analyze();
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
  });
}
