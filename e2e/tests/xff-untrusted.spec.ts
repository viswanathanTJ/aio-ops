import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';

// The only trusted proxy is some other address, so X-Forwarded-For from this browser is ignored.
test.use({ isolated: true, serverEnv: { AIO_OPS_TRUSTED_PROXIES: '10.255.255.255/32' } });

test('a spoofed X-Forwarded-For from an untrusted peer does not get around the allowlist', async ({
  page,
  server,
  browser
}) => {
  await ensureOwner(page, server);
  const added = await server.cli(['allowlist', 'add', '203.0.113.7']);
  expect(added.code, added.stderr).toBe(0);

  const spoofer = await browser.newContext({
    baseURL: server.url,
    extraHTTPHeaders: { 'x-forwarded-for': '203.0.113.7' }
  });
  try {
    const blocked = await spoofer.newPage();
    expect((await blocked.goto('/'))?.status()).toBe(403);
    await expect(blocked.getByRole('heading', { name: en['error.ipBlocked'] })).toBeVisible();
    expect((await spoofer.request.get('/api/health')).status()).toBe(403);
  } finally {
    await spoofer.close();
  }
});
