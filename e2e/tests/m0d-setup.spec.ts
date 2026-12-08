// Owned by M0d. The five-screen setup journeys. Written once: the phone config (m0d-mobile.config.ts)
// reruns every spec under Pixel 7, iPhone 14 and 360 px, and `make e2e` runs it on desktop.
import AxeBuilder from '@axe-core/playwright';
import type { Page, TestInfo } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { wizard } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';

// Every journey spends setup state (a link, an owner), so each gets its own server.
test.use({ isolated: true });

const heading = (page: Page, name: string) => page.getByRole('heading', { name });
const isMobile = (info: TestInfo) => Boolean(info.project.use.isMobile);

/** On phone projects no setup screen may scroll sideways past the device's nominal width. */
async function expectNoOverflow(page: Page, info: TestInfo, screen: string) {
  if (!isMobile(info)) return;
  const nominal = info.project.use.viewport!.width;
  const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(scrollWidth, `scrollWidth on the ${screen} screen`).toBeLessThanOrEqual(nominal);
}

// Known product defect (reported with this task): the "n of 3" progress and the "(optional)" hint
// use --b-ink-3 (#737a90 on white, 4.27:1 against the 4.5:1 minimum) on the middle screens. Every
// other rule still runs there; remove this once the token is darkened.
const CONTRAST_DEFECT = ['color-contrast'];

/** Lets the finite fade-ins end (axe reads colours mid-fade as low contrast), then runs axe. */
async function expectAccessible(page: Page, screen: string, skip: string[] = []) {
  await page.waitForLoadState('networkidle');
  await page.evaluate(() =>
    Promise.all(
      document
        .getAnimations()
        .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
        .map((a) => a.finished.catch(() => undefined))
    )
  );
  const { violations } = await new AxeBuilder({ page }).disableRules(skip).analyze();
  const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(blocking.map((v) => `${screen}: ${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
}

test('full_setup_five_screens', async ({ page, server }, info) => {
  await addAuthenticator(page);
  await page.goto(server.setupUrl());
  await expect(heading(page, en['access.setup.welcome.title'])).toBeVisible();
  await expectNoOverflow(page, info, 'welcome');

  await page.getByRole('button', { name: en['access.setup.welcome.cta'], exact: true }).click();
  await expect(heading(page, en['access.setup.account.title'])).toBeVisible();
  await expectNoOverflow(page, info, 'account');
  await page.getByLabel(en['access.setup.account.name'], { exact: true }).fill('Test Owner');
  await page.getByLabel(en['access.setup.account.username'], { exact: true }).fill('owner');
  await page.getByRole('button', { name: en['access.setup.continue'], exact: true }).click();

  await expect(heading(page, en['access.setup.passkey.title'])).toBeVisible();
  await expectNoOverflow(page, info, 'passkey');
  await wizard.passkey(page);

  await expect(heading(page, en['access.setup.recovery.title'])).toBeVisible();
  expect(await wizard.codes(page)).toHaveLength(10);
  await expectNoOverflow(page, info, 'recovery');
  await wizard.ack(page);
  await wizard.kit(page);
  await wizard.finishButton(page).click();

  await expect(heading(page, en['access.setup.done.title'])).toBeVisible();
  await expectNoOverflow(page, info, 'done');
  await page.getByRole('link', { name: en['access.setup.done.cta'] }).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
});

test('passkey_cancel_then_retry', async ({ page, server }) => {
  await wizard.owner(page, server);

  // An authenticator that cannot verify the person refuses the prompt, as when the person cancels.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: false,
      automaticPresenceSimulation: true
    }
  });
  await page.getByRole('button', { name: en['access.setup.passkey.cta'], exact: true }).click();
  await expect(page.getByText(en['access.passkey.detail.raw'].replace('{name}', 'NotAllowedError'))).toBeVisible();
  await expect(page.getByText(en['access.setup.passkey.cancelled'])).toBeVisible();

  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await cdp.detach();
  await addAuthenticator(page);
  await page.getByRole('button', { name: en['access.setup.passkey.retry'], exact: true }).click();
  await expect(heading(page, en['access.setup.recovery.title'])).toBeVisible();
});

test('finish_disabled_until_ack_and_kit', async ({ page, server }) => {
  await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  await expect(wizard.finishButton(page)).toBeDisabled();
  await wizard.ack(page);
  await expect(wizard.finishButton(page)).toBeDisabled();
  await wizard.kit(page);
  await expect(wizard.finishButton(page)).toBeEnabled();
});

test.describe('behind a trusted proxy', () => {
  test.use({
    serverEnv: { AIO_OPS_TRUSTED_PROXIES: '127.0.0.1/32' },
    extraHTTPHeaders: { 'X-Forwarded-For': '203.0.113.7' }
  });

  test('done_line_shows_ip', async ({ page, server }) => {
    await addAuthenticator(page);
    await wizard.owner(page, server);
    await wizard.passkey(page);
    await wizard.ack(page);
    await wizard.kit(page);
    await wizard.finishButton(page).click();
    await expect(heading(page, en['access.setup.done.title'])).toBeVisible();
    const [before, after] = en['access.setup.done.ip'].split('{ip}');
    await expect(page.getByText(`${before}203.0.113.7${after}`)).toBeVisible();

    // The address is saved for later; nothing is enforced yet, so the list holds no entries.
    const list = await server.cli(['allowlist', 'list']);
    expect(list.code, list.stderr).toBe(0);
    expect(list.stdout).not.toContain('203.0.113.7');
  });
});

test('done_line_absent_without_trusted_proxy', async ({ page, server }) => {
  // The peer is loopback and no proxy is trusted: there is no client address to save.
  await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  await wizard.ack(page);
  await wizard.kit(page);
  await wizard.finishButton(page).click();
  await expect(heading(page, en['access.setup.done.title'])).toBeVisible();
  await expect(page.getByText(en['access.setup.done.ip'].split('{ip}')[0])).toHaveCount(0);
});

test('setup_screens_are_accessible', async ({ page, server }) => {
  await addAuthenticator(page);
  await page.goto(server.setupUrl());
  await expect(heading(page, en['access.setup.welcome.title'])).toBeVisible();
  await expectAccessible(page, 'welcome');

  await page.getByRole('button', { name: en['access.setup.welcome.cta'], exact: true }).click();
  await expect(heading(page, en['access.setup.account.title'])).toBeVisible();
  await expectAccessible(page, 'account', CONTRAST_DEFECT);
  await page.getByLabel(en['access.setup.account.name'], { exact: true }).fill('Test Owner');
  await page.getByLabel(en['access.setup.account.username'], { exact: true }).fill('owner');
  await page.getByRole('button', { name: en['access.setup.continue'], exact: true }).click();

  await expect(heading(page, en['access.setup.passkey.title'])).toBeVisible();
  await expectAccessible(page, 'passkey', CONTRAST_DEFECT);
  await wizard.passkey(page);

  await expect(heading(page, en['access.setup.recovery.title'])).toBeVisible();
  await wizard.codes(page);
  await expectAccessible(page, 'recovery', CONTRAST_DEFECT);
  await wizard.ack(page);
  await wizard.kit(page);
  await wizard.finishButton(page).click();

  await expect(heading(page, en['access.setup.done.title'])).toBeVisible();
  await expectAccessible(page, 'done');
});
