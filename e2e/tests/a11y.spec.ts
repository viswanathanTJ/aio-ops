import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { confirmSudo, ensureOwner, openAccount, signIn, signOut } from '../fixtures/owner.ts';
import { createInvite, displayNameOf } from '../fixtures/invite.ts';
import { collectCspViolations, expect, expectNoThirdPartyRequests, test } from '../fixtures/server.ts';
import { templateRegex, type CspViolation } from '../fixtures/helpers.ts';
import { tamperAuditRow } from '../fixtures/tamper.ts';
import { totp } from '../fixtures/totp.ts';
import { addAuthenticator } from '../fixtures/webauthn.ts';

// One tour of the app per colour scheme. It completes setup and resets the owner's passkeys, so
// each scheme gets its own server.
test.use({ isolated: true });

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];

// The one accepted exception, documented in shell.spec.ts: SvelteKit's route announcer carries an
// inline style (it fires on every full page load). Chromium reports it against the document and
// names only the app's script chunk, so these report shapes cannot prove who set the style. The
// proof is `csp.unexpectedInlineStyles()`: a MutationObserver sees every element that gets a
// `style` attribute and lets through only #svelte-announcer and elements a script marks
// `data-cssom-style` (CSSOM positioning, which CSP does not govern).
const isAnnouncerStyleBlock = (v: CspViolation) =>
  v.source === 'event'
    ? v.violatedDirective === 'style-src-attr' && v.blockedURI === 'inline' && v.sourceFile.includes('/_app/immutable/')
    : /^Applying inline style violates/.test(v.sample);

type Csp = Awaited<ReturnType<typeof collectCspViolations>>;

/** Asserts no CSP violation (bar the announcer's) and no inline style (bar the two exemptions). */
function expectCleanCsp(csp: Csp, label: string) {
  expect(csp.all().filter((v) => !isAnnouncerStyleBlock(v)), `CSP violations on ${label}`).toEqual([]);
  expect(csp.unexpectedInlineStyles(), `inline styles on ${label} other than the route announcer`).toEqual([]);
}

/** Fails the test at the end with every serious or critical axe violation found, per page. */
function scanner(page: Page) {
  const found: string[] = [];
  return {
    async scan(label: string) {
      await page.waitForLoadState('networkidle');
      const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
      for (const v of violations) {
        if (v.impact === 'serious' || v.impact === 'critical') {
          found.push(`${label}: ${v.id} (${v.impact}): ${v.help} [${v.nodes.map((n) => n.target.join(' ')).join(' | ')}]`);
        }
      }
    },
    check: () => expect(found).toEqual([])
  };
}

for (const scheme of ['light', 'dark'] as const) {
  test(`every screen is accessible (${scheme})`, async ({ page, server, agent, browser }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme: scheme });
    expectNoThirdPartyRequests(page);
    const csp = await collectCspViolations(page);
    const axe = scanner(page);
    const heading = (name: string) => page.getByRole('heading', { name });
    const nav = page.getByRole('navigation', { name: en['nav.label'] });

    // Setup: the first wizard step, before the owner exists.
    await page.goto(server.setupUrl());
    await expect(heading(en['setup.owner.title'])).toBeVisible();
    await axe.scan('/setup');

    const owner = await ensureOwner(page, server);

    // Signed-in screens.
    const auth = await signIn(page, owner);
    await expect(page.getByText(en['dashboard.agentDown'])).toBeVisible();
    await axe.scan('/ (agent down)');
    await agent.start();
    // The server notices the agent on its next 5 s ping.
    await expect(async () => {
      await page.goto('/');
      await expect(heading(en['dashboard.host.title'])).toBeVisible({ timeout: 1000 });
    }).toPass({ timeout: 12_000, intervals: [500] });
    await axe.scan('/');
    await openAccount(page);
    await axe.scan('/account');
    await nav.getByRole('link', { name: en['nav.security'] }).click();
    await expect(heading(en['security.allowlist.title'])).toBeVisible();
    await axe.scan('/security');
    await page.getByLabel(en['security.allowlist.cidr']).fill('10.0.0.0/8');
    await page.getByRole('button', { name: en['security.allowlist.add'] }).click();
    await expect(page.getByRole('dialog', { name: en['sudo.title'] })).toBeVisible();
    await axe.scan('sudo dialog');
    await page.getByRole('button', { name: en['sudo.cancel'] }).click();

    // A password and an authenticator app, so that sign-in has a second step to show.
    await openAccount(page);
    await page.getByLabel(en['password.new']).fill('correct horse battery staple');
    await page.getByRole('button', { name: en['password.set'], exact: true }).click();
    await confirmSudo(page);
    await expect(page.getByText(en['password.saved'])).toBeVisible();
    await page.getByText(en['totp.manual']).click();
    const secret = (await page.getByTestId('totp-secret').textContent())!.trim();
    await page.getByLabel(en['totp.code']).fill(totp(secret, await server.clock.now()));
    await page.getByRole('button', { name: en['totp.confirm'] }).click();
    await expect(page.getByText(en['totp.done'])).toBeVisible();
    await axe.scan('/account (password and app set)');
    await signOut(page);

    // Every sign-in state.
    await expect(page.getByRole('button', { name: en['signin.passkey'] })).toBeVisible();
    await axe.scan('/signin (choose)');
    await page.getByRole('button', { name: en['signin.password.link'] }).click();
    await axe.scan('/signin (password)');
    await page.getByLabel(en['signin.username']).fill(owner.username);
    await page.getByLabel(en['signin.password'], { exact: true }).fill('correct horse battery staple');
    await page.getByRole('button', { name: en['signin.continue'] }).click();
    await expect(heading(en['signin.totp.title'])).toBeVisible();
    await axe.scan('/signin (second step)');
    await page.goto('/signin');
    await page.getByRole('button', { name: en['signin.recovery.link'] }).click();
    await expect(heading(en['signin.recovery.title'])).toBeVisible();
    await axe.scan('/signin (recovery)');
    // A failed attempt shows an error banner.
    await page.getByLabel(en['signin.username']).fill(owner.username);
    await page.getByLabel(en['signin.recovery.code']).fill('NOPE-NOPE');
    await page.getByRole('button', { name: en['signin.verify'] }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    await axe.scan('/signin (error)');
    await auth.remove();

    // Re-enrolment page (and its recovery-code view), through a fresh link.
    const reset = await server.cli(['user', 'reset-passkeys', owner.username]);
    const link = reset.stdout.match(/Enrolment link \(valid 30 minutes, single use\): (\S+)/)?.[1];
    expect(link, reset.stdout + reset.stderr).toBeTruthy();
    const enrolAuth = await addAuthenticator(page);
    await page.goto(link!);
    await expect(heading(en['enrol.heading'].replace('{username}', owner.username))).toBeVisible();
    await axe.scan('/enrol');
    await page.getByRole('button', { name: en['enrol.create'] }).click();
    await page.getByRole('button', { name: en['enrol.finish'] }).click();
    await expect(heading(en['enrol.codes.title'])).toBeVisible();
    await axe.scan('/enrol (recovery codes)');
    await page.getByLabel(en['recovery.saved']).check();
    await page.getByRole('button', { name: en['recovery.continue'] }).click();
    await expect(heading(en['enrol.done.title'])).toBeVisible();
    await axe.scan('/enrol (done)');
    await enrolAuth.remove();

    // The page a blocked address sees.
    const added = await server.cli(['allowlist', 'add', '127.0.0.1']);
    expect([0, 1]).toContain(added.code);
    const outsider = await browser.newContext({
      baseURL: server.url,
      colorScheme: scheme,
      extraHTTPHeaders: { 'x-forwarded-for': '203.0.113.9' }
    });
    try {
      const blocked = await outsider.newPage();
      const blockedCsp = await collectCspViolations(blocked);
      await blocked.goto('/');
      await expect(blocked.getByRole('heading', { name: en['error.ipBlocked'] })).toBeVisible();
      const blockedAxe = scanner(blocked);
      await blockedAxe.scan('blocked page');
      blockedAxe.check();
      expectCleanCsp(blockedCsp, 'the blocked page');
    } finally {
      await outsider.close();
    }

    axe.check();
    expectCleanCsp(csp, 'the main pages');
  });
}

for (const scheme of ['light', 'dark'] as const) {
  test(`users and invite screens are accessible (${scheme})`, async ({ page, server, browser }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme: scheme });
    expectNoThirdPartyRequests(page);
    const csp = await collectCspViolations(page);
    const axe = scanner(page);
    await signIn(page, await ensureOwner(page, server));

    // Users, then the invite dialog before and after the link exists.
    await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.users'] }).click();
    await expect(page.getByRole('heading', { name: new RegExp(`^${en['users.members.title']}`) })).toBeVisible();
    await axe.scan('/users');
    await page.getByRole('button', { name: en['invite.open'] }).click();
    await expect(page.getByRole('dialog', { name: en['invite.title'] })).toBeVisible();
    await axe.scan('/users (invite dialog)');
    await page.keyboard.press('Escape');
    const link = await createInvite(page, 'operator');
    await axe.scan('/users (with an open invite)');

    // The invite page, in each state, as the invitee in a browser of their own.
    const guest = await browser.newContext({ baseURL: server.url, colorScheme: scheme });
    try {
      const guestPage = await guest.newPage();
      await addAuthenticator(guestPage);
      const invite = scanner(guestPage);
      const inviteCsp = await collectCspViolations(guestPage);
      await guestPage.goto(link);
      await expect(guestPage.getByLabel(en['invite.accept.username'])).toBeVisible();
      await invite.scan('/invite (profile)');
      await guestPage.getByLabel(en['invite.accept.username']).fill('olive');
      await guestPage.getByLabel(en['invite.accept.name']).fill(displayNameOf('olive'));
      await guestPage.getByRole('button', { name: en['invite.accept.continue'], exact: true }).click();
      await expect(guestPage.getByRole('heading', { name: en['invite.accept.method.title'] })).toBeVisible();
      await invite.scan('/invite (method)');

      // The owner's Users screen now lists the pending invitee: open their actions menu, which is
      // drawn in the top layer, and close it with Escape.
      const menuName = en['users.menu.open'].replace('{name}', displayNameOf('olive'));
      await page.goto('/users');
      const trigger = page.getByRole('button', { name: menuName });
      await trigger.click();
      const actions = page.getByRole('group', { name: menuName });
      await expect(actions.getByRole('button', { name: en['users.action.remove'] })).toBeVisible();
      await axe.scan('/users (actions menu)');
      await page.keyboard.press('Escape');
      await expect(actions).toBeHidden();
      await expect(trigger).toBeFocused();
      await guestPage.getByRole('button', { name: en['invite.accept.password'], exact: true }).click();
      await expect(guestPage.getByLabel(en['invite.accept.password.label'])).toBeVisible();
      await invite.scan('/invite (password)');
      await guestPage.getByRole('button', { name: en['invite.accept.back'], exact: true }).click();
      await guestPage.getByRole('button', { name: en['invite.accept.passkey'], exact: true }).click();
      await expect(guestPage.getByText(en['invite.accept.passkeyAdded'])).toBeVisible();
      await guestPage.getByRole('button', { name: en['invite.accept.finish'], exact: true }).click();
      await expect(guestPage.getByRole('heading', { name: en['invite.accept.codes.title'] })).toBeVisible();
      await invite.scan('/invite (recovery codes)');
      invite.check();
      expectCleanCsp(inviteCsp, 'the invite page');
    } finally {
      await guest.close();
    }
    axe.check();
    expectCleanCsp(csp, 'the main pages');
  });
}

for (const scheme of ['light', 'dark'] as const) {
  test(`audit screen is accessible (${scheme})`, async ({ page, server }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme: scheme });
    const axe = scanner(page);
    const csp = await collectCspViolations(page);
    await signIn(page, await ensureOwner(page, server));

    // The list with a row expanded.
    await page.getByRole('navigation', { name: en['nav.label'] }).getByRole('link', { name: en['nav.audit'] }).click();
    const table = page.getByRole('table', { name: en['audit.list'] });
    await expect(table).toBeVisible();
    await table.getByRole('button', { name: templateRegex(en['audit.row.show']) }).first().click();
    await expect(table.getByText(en['audit.row.hash'])).toBeVisible();
    await axe.scan('/audit (row expanded)');

    // The banner for a log that was edited behind the server's back.
    const res = await page.request.get('/api/audit?limit=200');
    const { entries } = (await res.json()) as { entries: Array<{ seq: number }> };
    tamperAuditRow(server.dataDir, entries[Math.floor(entries.length / 2)].seq);
    await page.reload();
    await expect(page.getByRole('alert')).toBeVisible();
    await axe.scan('/audit (chain broken)');
    axe.check();
    expectCleanCsp(csp, 'the audit page');
  });
}
