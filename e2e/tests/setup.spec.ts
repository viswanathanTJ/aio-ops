import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner, KIT_FILENAME, signIn, wizard } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';

// Every test here spends setup state (an owner, a used link), so each gets its own server.
test.use({ isolated: true });

const notFound = (page: import('@playwright/test').Page) =>
  page.getByRole('heading', { name: en['error.notFound.title'] });

test('setup token 404 cases', async ({ page, server }) => {
  for (const path of ['/setup', '/setup?token=not-a-real-token']) {
    const res = await page.goto(path);
    expect(res?.status(), path).toBe(404);
    await expect(notFound(page), path).toBeVisible();
  }

  // A new link retires the old one.
  const old = server.setupUrl();
  const reissued = await server.cli(['setup-token']);
  expect(reissued.code, reissued.stderr).toBe(0);
  const fresh = /Setup link \(valid 30 minutes\): (\S+)/.exec(reissued.stdout)?.[1];
  expect(fresh).toBeTruthy();
  expect((await page.goto(old))?.status()).toBe(404);

  // A valid link opens the wizard and its token leaves the address bar.
  expect((await page.goto(fresh!))?.status()).toBe(200);
  await expect(page.getByRole('heading', { name: en['access.setup.welcome.title'] })).toBeVisible();
  expect(new URL(page.url()).search).toBe('');

  // Thirty minutes later the link has expired.
  await server.clock.advance(31 * 60);
  expect((await page.goto(fresh!))?.status()).toBe(404);
  await expect(notFound(page)).toBeVisible();
});

test('finish stays disabled until the codes are acknowledged and the kit is downloaded', async ({ page, server }) => {
  await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  await expect(wizard.finishButton(page)).toBeDisabled();
  await wizard.ack(page);
  await expect(wizard.finishButton(page)).toBeDisabled();
  await wizard.kit(page);
  await expect(wizard.finishButton(page)).toBeEnabled();
});

test('full setup signs the owner in and downloads the recovery kit', async ({ page, server }) => {
  const auth = await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  const codes = await wizard.codes(page);
  expect(codes).toHaveLength(10);
  for (const code of codes) expect(code).toMatch(/^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
  await wizard.ack(page);
  const { download, text } = await wizard.kit(page);
  expect(download.suggestedFilename()).toBe(KIT_FILENAME);
  expect(text).toContain('AIO Ops recovery kit');
  expect(text).toContain(server.url);
  expect(text).toContain('Username: owner');
  for (const code of codes) expect(text).toContain(code);
  expect(text).toContain('sudo aio-ops allowlist add <your-ip>');
  expect(text).toContain('aio-ops user reset-passkeys owner');

  await wizard.finishButton(page).click();
  await expect(page.getByRole('heading', { name: en['access.setup.done.title'] })).toBeVisible();
  await page.getByRole('link', { name: en['access.setup.done.cta'] }).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  const session = await page.request.get('/api/session');
  expect(session.status()).toBe(200);
  expect((await session.json()).user.username).toBe('owner');
  expect((await auth.credentials()).length).toBe(1);

  // Setup is closed for good, and the closed page never reveals why.
  expect((await page.goto(server.setupUrl()))?.status()).toBe(404);
  await expect(notFound(page)).toBeVisible();
});

test('closed tab resumes setup at the recovery codes', async ({ page, server, context }) => {
  await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  await page.close();

  // A new tab has no setup token in its sessionStorage: the link resumes where the server left off.
  const tab = await context.newPage();
  await tab.goto(server.setupUrl());
  await expect(tab.getByRole('heading', { name: en['access.setup.recovery.title'] })).toBeVisible();
  await expect(tab.getByRole('list', { name: en['access.brand.codesLabel'] }).getByRole('listitem')).toHaveCount(10);
});

test('reload after acknowledging the codes but before the kit shows new codes and the kit holds them', async ({ page, server }) => {
  await addAuthenticator(page);
  await wizard.owner(page, server);
  await wizard.passkey(page);
  const first = await wizard.codes(page);
  await wizard.ack(page);
  await expect(wizard.finishButton(page)).toBeDisabled();

  // The first set only ever lived in this page's memory.
  await page.reload();
  await expect(page.getByRole('heading', { name: en['access.setup.recovery.title'] })).toBeVisible();
  const second = await wizard.codes(page);
  expect(second.filter((c) => first.includes(c))).toEqual([]);
  await expect(page.getByLabel(en['access.setup.recovery.ack'])).not.toBeChecked();
  await expect(wizard.finishButton(page)).toBeDisabled();

  await wizard.ack(page);
  const { text } = await wizard.kit(page);
  for (const code of second) expect(text).toContain(code);
  for (const code of first) expect(text).not.toContain(code);
  await wizard.finish(page);
});

test('passkey sign-in after sign-out uses a discoverable credential', async ({ page, server }) => {
  const owner = await ensureOwner(page, server);
  await signIn(page, owner);

  // Sign out through the API: the UI has no sign-out control yet.
  const { csrf_token } = await (await page.request.get('/api/session')).json();
  const out = await page.request.post('/api/auth/logout', { headers: { 'x-csrf-token': csrf_token } });
  expect(out.ok()).toBe(true);
  expect((await page.request.get('/api/session')).status()).toBe(401);

  const starts: string[] = [];
  const finishes: string[] = [];
  page.on('request', (req) => {
    if (req.url().endsWith('/api/auth/passkey/start')) starts.push(req.postData() ?? '');
    if (req.url().endsWith('/api/auth/passkey/finish')) finishes.push(req.postData() ?? '');
  });
  await page.goto('/signin');
  await page.getByRole('button', { name: en['access.signin.passkey'] }).click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();

  // No username was sent, and the authenticator answered with the user handle of a resident key.
  expect(starts).toHaveLength(1);
  expect(JSON.parse(starts[0] || '{}').username ?? null).toBeNull();
  const credential = JSON.parse(finishes[0]).credential;
  expect(credential.response.userHandle).toBeTruthy();
});
