import type { Browser, BrowserContext, Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, signIn } from '../fixtures/owner.ts';
import { collectCspViolations, expect, expectNoThirdPartyRequests, test } from '../fixtures/server.ts';

// Both tests change the allowlist (and the first spends the sudo window): own server each.
test.use({ isolated: true });

/** A browser context whose requests reach the (trusted-proxy) server as coming from `ip`. */
async function contextFrom(browser: Browser, baseURL: string, ip: string) {
  return browser.newContext({ baseURL, extraHTTPHeaders: { 'x-forwarded-for': ip } });
}

const blockedCopy = (page: Page) => page.getByRole('heading', { name: en['error.ipBlocked'] });

/** Opens the page a blocked client sees, with the third-party and CSP guards armed first. */
async function openBlocked(context: BrowserContext) {
  const page = await context.newPage();
  expectNoThirdPartyRequests(page);
  const csp = await collectCspViolations(page);
  return { page, csp };
}

test('whole-panel allowlist blocks an unlisted IP and exempts /hooks', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.security'] }).click();
  await page.getByLabel(en['security.allowlist.cidr']).fill('127.0.0.1');
  await page.getByRole('button', { name: en['security.allowlist.add'] }).click();
  await confirmSudo(page);
  await expect(
    page.getByRole('list', { name: en['security.allowlist.list'] }).getByRole('listitem').filter({ hasText: '127.0.0.1/32' })
  ).toBeVisible();

  const outsider = await contextFrom(browser, server.url, '203.0.113.7');
  try {
    const { page: blocked, csp } = await openBlocked(outsider);
    const res = await blocked.goto('/');
    expect(res?.status()).toBe(403);
    await expect(blockedCopy(blocked)).toBeVisible();
    expect(csp.all(), 'CSP violations on the blocked page').toEqual([]);

    expect((await outsider.request.get('/api/health')).status()).toBe(403);
    // Webhooks come from third parties: no allowlist, so the request reaches the router (no such hook: 404).
    expect((await outsider.request.get('/hooks/test')).status()).toBe(404);
  } finally {
    await outsider.close();
  }
});

test('break-glass allowlist add lets the blocked IP back in', async ({ page, server, browser }) => {
  await ensureOwner(page, server);
  // A non-empty list turns the allowlist on; the address may already be there (exit 1).
  const first = await server.cli(['allowlist', 'add', '127.0.0.1']);
  expect([0, 1]).toContain(first.code);

  const outsider = await contextFrom(browser, server.url, '203.0.113.8');
  try {
    const { page: blocked, csp } = await openBlocked(outsider);
    expect((await blocked.goto('/'))?.status()).toBe(403);
    await expect(blockedCopy(blocked)).toBeVisible();
    expect(csp.all(), 'CSP violations on the blocked page').toEqual([]);

    const added = await server.cli(['allowlist', 'add', '203.0.113.8']);
    expect(added.code, added.stderr).toBe(0);

    await blocked.reload();
    await blocked.waitForURL((url) => url.pathname === '/signin');
    await expect(blocked.getByRole('button', { name: en['signin.passkey'] })).toBeVisible();
  } finally {
    await outsider.close();
  }
});
