import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { acceptInvite, createInvite, displayNameOf } from '../fixtures/invite.ts';
import { ensureOwner, OWNER_DISPLAY_NAME, signIn, sudoThen, sudoUntil } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';

// Roles, sessions and removals are account state: each test gets its own server.
test.use({ isolated: true });

const row = (page: Page, username: string) =>
  page.getByRole('table', { name: en['users.members.list'] }).getByRole('row').filter({ hasText: username });
const roleSelect = (page: Page, displayName: string) =>
  page.getByLabel(en['users.role.label'].replace('{name}', displayName));
const rowMenu = async (page: Page, displayName: string, item: string) => {
  await page.getByRole('button', { name: en['users.menu.open'].replace('{name}', displayName) }).click();
  await page.getByRole('group', { name: en['users.menu.open'].replace('{name}', displayName) }).getByRole('button', { name: item }).click();
};
/** The page does not poll, so a person who joined in another browser shows up after a reload. */
const reloadUsers = async (page: Page) => {
  await page.reload();
  await expect(page.getByRole('heading', { name: new RegExp(`^${en['users.members.title']}`) })).toBeVisible();
};
const openUsers = async (page: Page) => {
  await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.users'] }).click();
  await expect(page.getByRole('heading', { name: new RegExp(`^${en['users.members.title']}`) })).toBeVisible();
};

test('operator gets 403 on the users API and sees no Users nav', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const olive = await acceptInvite(browser, server, await createInvite(page, 'operator'), { username: 'olive', method: 'passkey' });
  try {
    const res = await olive.page.request.get('/api/users');
    expect(res.status()).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe('forbidden');
    await expect(olive.page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.users'] })).toHaveCount(0);
    await olive.page.goto('/users');
    await olive.page.waitForURL((url) => url.pathname === '/');
  } finally {
    await olive.context.close();
  }
});

test('the last owner cannot demote themselves', async ({ page, server }) => {
  await signIn(page, await ensureOwner(page, server));
  await openUsers(page);
  const select = roleSelect(page, OWNER_DISPLAY_NAME);
  await select.selectOption('operator');
  const alert = page.getByRole('alert');
  await sudoThen(page, alert);
  await expect(alert).toContainText(en['users.error.lastOwner']);
  await expect(select).toHaveValue('owner');
});

test('owner disables an operator and their session ends within 5 s', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const olive = await acceptInvite(browser, server, await createInvite(page, 'operator'), { username: 'olive', method: 'passkey' });
  await reloadUsers(page);
  try {
    await rowMenu(page, displayNameOf('olive'), en['users.action.disable']);
    await sudoThen(page, row(page, 'olive').getByText(en['users.status.disabled']));
    // Nothing is polled: the operator finds out on the next call to the server.
    await olive.page.goto('/');
    await olive.page.waitForURL((url) => url.pathname === '/signin', { timeout: 5000 });
  } finally {
    await olive.context.close();
  }
});

test('owner signs another user out everywhere', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const olive = await acceptInvite(browser, server, await createInvite(page, 'operator'), { username: 'olive', method: 'passkey' });
  await reloadUsers(page);
  try {
    await rowMenu(page, displayNameOf('olive'), en['users.action.signOut']);
    await sudoThen(page, page.getByText(en['users.signedOut'].replace('{name}', displayNameOf('olive'))));
    await olive.page.goto('/');
    await olive.page.waitForURL((url) => url.pathname === '/signin', { timeout: 5000 });
  } finally {
    await olive.context.close();
  }
});

test('owner changes a viewer to operator and the change is in the audit log', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const vera = await acceptInvite(browser, server, await createInvite(page, 'viewer'), { username: 'vera', method: 'passkey' });
  await reloadUsers(page);
  try {
    const select = roleSelect(page, displayNameOf('vera'));
    await expect(select).toHaveValue('viewer');
    await select.selectOption('operator');
    const audit = async () => {
      const res = await page.request.get('/api/audit?action=user');
      expect(res.status()).toBe(200);
      return ((await res.json()) as { entries: Array<{ action: string; summary: Record<string, string> }> }).entries;
    };
    await sudoUntil(page, async () => {
      expect((await audit()).map((e) => e.action)).toContain('user.role_changed');
    });
    await expect(select).toHaveValue('operator');

    const entries = await audit();
    const changed = entries.find((e) => e.action === 'user.role_changed');
    expect(changed, JSON.stringify(entries)).toBeTruthy();
    expect(changed!.summary).toMatchObject({ from: 'viewer', to: 'operator' });
  } finally {
    await vera.context.close();
  }
});

test('owner removes a user after typing their username', async ({ page, server, browser }) => {
  await signIn(page, await ensureOwner(page, server));
  const olive = await acceptInvite(browser, server, await createInvite(page, 'operator'), { username: 'olive', method: 'passkey' });
  await reloadUsers(page);
  try {
    await rowMenu(page, displayNameOf('olive'), en['users.action.remove']);
    const dialog = page.getByRole('dialog', { name: en['users.remove.title'].replace('{name}', displayNameOf('olive')) });
    const confirm = dialog.getByRole('button', { name: en['typed.confirm'], exact: true });
    await expect(confirm).toBeDisabled();
    await dialog.getByLabel(en['users.remove.label'].replace('{username}', 'olive')).fill('olive');
    await confirm.click();
    await sudoUntil(page, () => expect(row(page, 'olive')).toHaveCount(0, { timeout: 1000 }));
  } finally {
    await olive.context.close();
  }
});
