import { en } from '../../web/src/lib/i18n/en.ts';
import { acceptInvite, createInvite, displayNameOf } from '../fixtures/invite.ts';
import { ensureOwner, signIn, signOut, sudoThen } from '../fixtures/owner.ts';
import { templateRegex } from '../fixtures/helpers.ts';
import { expect, test } from '../fixtures/server.ts';
import { totp } from '../fixtures/totp.ts';

// Accepting an invite spends it and one journey moves the server clock by 48 h, so every test
// gets a server of its own.
test.use({ isolated: true });

test('owner invites an operator who accepts with a passkey', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'operator', 'olive@ops.example.com');
  expect(link).toContain('/invite?token=');

  const olive = await acceptInvite(browser, server, link, { username: 'olive', method: 'passkey' });
  try {
    expect(new URL(olive.page.url()).pathname).toBe('/');
    // The token is gone from the address bar once the page has read it.
    expect(olive.page.url()).not.toContain('token');
    await olive.page.getByRole('button', { name: en['topbar.profile'] }).click();
    await expect(olive.page.getByText(displayNameOf('olive'))).toBeVisible();
  } finally {
    await olive.context.close();
  }
});

test('an invitee can accept in a browser that already has a signed-in session', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'viewer');

  // Same context, same session cookie: the page sends the CSRF token the server then demands.
  await page.goto(link);
  await page.getByLabel(en['invite.accept.username']).fill('vera');
  await page.getByLabel(en['invite.accept.name']).fill(displayNameOf('vera'));
  await page.getByRole('button', { name: en['invite.accept.continue'], exact: true }).click();
  await expect(page.getByRole('heading', { name: en['invite.accept.method.title'] })).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('invitee accepts with password and authenticator, then signs in again with password+TOTP', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'operator');

  const pat = await acceptInvite(browser, server, link, { username: 'pat', method: 'password' });
  try {
    await signOut(pat.page);
    // Accepting used this 30-second step; a second code for the same user needs the next one.
    await server.clock.advance(30);
    await pat.page.getByRole('button', { name: en['signin.password.link'] }).click();
    await pat.page.getByLabel(en['signin.username']).fill('pat');
    await pat.page.getByLabel(en['signin.password'], { exact: true }).fill(pat.password!);
    await pat.page.getByRole('button', { name: en['signin.continue'] }).click();
    await pat.page.getByLabel(en['signin.totp.code']).fill(totp(pat.totpSecret!, await server.clock.now()));
    await pat.page.getByRole('button', { name: en['signin.verify'] }).click();
    await pat.page.waitForURL((url) => url.pathname === '/');
    await expect(pat.page.getByRole('navigation', { name: en['nav.label'] })).toBeVisible();
  } finally {
    await pat.context.close();
  }
});

test('an invite link works only once', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'operator');
  const first = await acceptInvite(browser, server, link, { username: 'once', method: 'passkey' });
  await first.context.close();

  const late = await browser.newContext({ baseURL: server.url });
  try {
    const latePage = await late.newPage();
    await latePage.goto(link);
    await expect(latePage.getByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  } finally {
    await late.close();
  }
});

test('an expired invite shows the expired message', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'operator');
  await server.clock.advance(172801);

  const guest = await browser.newContext({ baseURL: server.url });
  try {
    const guestPage = await guest.newPage();
    await guestPage.goto(link);
    await expect(guestPage.getByText(en['error.expired'])).toBeVisible();
  } finally {
    await guest.close();
  }
});

test('revoking an invite makes its link not found', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const link = await createInvite(page, 'viewer', 'revoked@ops.example.com');

  const invites = page.getByRole('table', { name: en['users.invites.list'] });
  await invites.getByRole('button', { name: templateRegex(en['users.invites.revoke.label']) }).click();
  await sudoThen(page, page.getByText(en['users.invites.empty']));

  const guest = await browser.newContext({ baseURL: server.url });
  try {
    const guestPage = await guest.newPage();
    await guestPage.goto(link);
    await expect(guestPage.getByRole('heading', { name: en['error.notFound.title'] })).toBeVisible();
  } finally {
    await guest.close();
  }
});
