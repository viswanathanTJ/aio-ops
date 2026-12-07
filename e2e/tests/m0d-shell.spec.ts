import type { Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner, signIn } from '../fixtures/owner.ts';
import type { CspViolation } from '../fixtures/helpers.ts';
import { collectCspViolations, expect, test, type Server } from '../fixtures/server.ts';
import { hamburger, mobile, nav, navTo, nominalWidth, openDrawer, type PhoneName } from './m0d-mobile.ts';

const ROUTES = ['/', '/users', '/security', '/account', '/audit'];

async function signedIn(page: Page, server: Server) {
  await signIn(page, await ensureOwner(page, server));
}

for (const device of ['Pixel 7', 'iPhone 14', 'Phone 360'] as PhoneName[]) {
  test.describe(`mobile shell (${device})`, () => {
    test.use(mobile(device));

    test('drawer_opens_closes_esc_scrim_focus', async ({ page, server }) => {
      await signedIn(page, server);
      const burger = hamburger(page);
      const panel = page.locator('#nav');
      await expect(burger).toBeVisible();
      await expect(burger).toHaveAccessibleName(en['access.shell.menu']);
      await expect(burger).toHaveAttribute('aria-expanded', 'false');
      await expect(panel).toBeHidden();

      await burger.click();
      await expect(burger).toHaveAttribute('aria-expanded', 'true');
      await expect(page.locator('nav.rail.open')).toHaveCount(1);
      await expect(panel).toBeVisible();
      // Open, the hamburger becomes a close button that sits above the panel and scrim, so focusing
      // it with Shift+Tab never lands on a covered control (WCAG 2.2 SC 2.4.11).
      await expect(burger).toHaveAccessibleName(en['access.shell.menu']);
      await expect(burger.locator('.ms')).toHaveText('close');
      await expect
        .poll(async () => (await panel.boundingBox())?.x ?? -999, { timeout: 3000 })
        .toBeGreaterThanOrEqual(0);
      const topmost = await burger.evaluate((el) => {
        const r = el.getBoundingClientRect();
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return hit !== null && el.contains(hit);
      });
      expect(topmost, 'hamburger is the topmost element at its centre while the drawer is open').toBe(true);
      const b = await burger.boundingBox();
      const l = await page.locator('nav.rail .panel .logo').boundingBox();
      expect(b && l, 'hamburger and logo both measured').toBeTruthy();
      expect(l!.x, 'drawer logo starts right of the close button').toBeGreaterThanOrEqual(b!.x + b!.width);

      // Esc closes and refocuses the hamburger.
      await page.keyboard.press('Escape');
      await expect(page.locator('nav.rail.open')).toHaveCount(0);
      await expect(burger).toHaveAttribute('aria-expanded', 'false');
      await expect(burger).toBeFocused();
      await expect(panel).toBeHidden();

      // The scrim closes it too.
      await burger.click();
      await expect(page.locator('nav.rail.open')).toHaveCount(1);
      await page.locator('.scrim').click({ position: { x: nominalWidth(device) - 10, y: 300 } });
      await expect(page.locator('nav.rail.open')).toHaveCount(0);
      await expect(panel).toBeHidden();

      // A link navigates and closes it.
      await navTo(page, en['nav.security']);
      await expect(page).toHaveURL(/\/security$/);
      await expect(page.locator('nav.rail.open')).toHaveCount(0);
    });

    test('only_announcer_has_style_attribute_after_drawer_use', async ({ page, server }) => {
      await signedIn(page, server);
      const csp = await collectCspViolations(page);
      await page.goto('/');
      await page.locator('#svelte-announcer').waitFor({ state: 'attached' });
      await openDrawer(page);
      await page.keyboard.press('Escape');
      await expect(page.locator('nav.rail.open')).toHaveCount(0);
      const styled = await page.$$eval('[style]', (els) => els.map((e) => e.id));
      expect(styled).toEqual(['svelte-announcer']);
      // The announcer's blocked inline style is the one known violation (see shell.spec.ts).
      const isAnnouncerStyleBlock = (v: CspViolation) =>
        v.source === 'event'
          ? v.violatedDirective.startsWith('style-src') && v.blockedURI === 'inline'
          : /^Applying inline style violates/.test(v.sample);
      expect(csp.all().filter((v) => !isAnnouncerStyleBlock(v))).toEqual([]);
    });

    test('no_horizontal_overflow_on_every_app_route', async ({ page, server }) => {
      await signedIn(page, server);
      const width = nominalWidth(device);
      for (const route of ROUTES) {
        await page.goto(route);
        await expect(nav(page)).toBeVisible();
        await page.waitForLoadState('networkidle');
        const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
        expect(scrollWidth, `scrollWidth on ${route}`).toBeLessThanOrEqual(width);
      }
    });

    test('visible_buttons_at_least_44px', async ({ page, server }) => {
      await signedIn(page, server);
      const small: string[] = [];
      const measure = (scope: string, targets: string) =>
        page.evaluate(([sel, tgt]) => {
          const out: string[] = [];
          let checked = 0;
          for (const root of document.querySelectorAll(sel)) {
            for (const el of root.querySelectorAll<HTMLElement>(tgt)) {
              if (el.closest('p')) continue; // inline text links/buttons in sentences
              const r = el.getBoundingClientRect();
              if (r.width === 0 || r.height === 0) continue;
              if (getComputedStyle(el).visibility === 'hidden') continue;
              checked++;
              if (r.height < 44 - 0.5 || r.width < 44 - 0.5) {
                out.push(`${el.tagName.toLowerCase()}.${el.className} "${(el.textContent ?? '').trim().slice(0, 30)}" ${r.width.toFixed(1)}x${r.height.toFixed(1)}`);
              }
            }
          }
          return { checked, small: out };
        }, [scope, targets]);
      // A minimum per scope, so the test cannot pass by measuring nothing. /users has the seeded
      // owner's row actions on top of the page buttons.
      // The dashboard has no controls in main while the agent is down, so '/' needs none.
      const minMain: Record<string, number> = { '/': 0, '/users': 2, '/security': 1, '/account': 1, '/audit': 1 };
      for (const route of ROUTES) {
        await page.goto(route);
        await expect(nav(page)).toBeVisible();
        await page.waitForLoadState('networkidle');
        const main = await measure('main', 'button, a.btn, [role=tab]');
        expect(main.checked, `buttons measured in main on ${route}`).toBeGreaterThanOrEqual(minMain[route] ?? 0);
        for (const s of main.small) small.push(`${route} main: ${s}`);
        await openDrawer(page);
        await expect(page.locator('#nav')).toBeVisible();
        // Wait for the slide-in to finish: the panel's left edge reaches the viewport.
        await expect
          .poll(async () => (await page.locator('#nav').boundingBox())?.x ?? -999, { timeout: 3000 })
          .toBeGreaterThanOrEqual(0);
        const drawer = await measure('#nav', 'button, a, [role=tab]'); // the drawer's targets are its links
        expect(drawer.checked, `buttons/links measured in the open drawer on ${route}`).toBeGreaterThan(0);
        for (const s of drawer.small) small.push(`${route} drawer: ${s}`);
      }
      expect(small, 'targets under 44px').toEqual([]);
    });

    test('sudo_dialog_is_a_sheet', async ({ page, server }) => {
      await signedIn(page, server);
      await page.goto('/security');
      await expect(page.getByRole('heading', { name: en['security.allowlist.title'] })).toBeVisible();
      await page.getByLabel(en['security.allowlist.cidr']).fill('203.0.113.0/24');
      await page.getByRole('button', { name: en['security.allowlist.add'] }).click();
      const dialog = page.getByRole('dialog', { name: en['sudo.title'] });
      await expect(dialog).toBeVisible();
      await expect
        .poll(
          async () => {
            const box = await dialog.boundingBox();
            const vh = await page.evaluate(() => window.innerHeight);
            return box ? Math.abs(box.y + box.height - vh) <= 1 : false;
          },
          { message: 'sheet bottom is at the viewport bottom', timeout: 3000 }
        )
        .toBe(true);
      const box = (await dialog.boundingBox())!;
      const vw = await page.evaluate(() => window.innerWidth);
      expect(Math.abs(box.width - vw)).toBeLessThanOrEqual(1);
    });

    test('reduced_motion_kills_animations', async ({ page, server }) => {
      await signedIn(page, server);
      await page.emulateMedia({ reducedMotion: 'reduce' });
      await page.goto('/');
      await openDrawer(page);
      const durations = await page.locator('#nav').evaluate((el) => getComputedStyle(el).transitionDuration);
      const seconds = durations.split(',').map((d) => Number.parseFloat(d.trim()));
      expect(seconds.length).toBeGreaterThan(0);
      for (const s of seconds) expect(s, `transition-duration "${durations}"`).toBeLessThanOrEqual(0.001);
    });

    test('no_lingering_transform_on_layout', async ({ page, server }) => {
      await signedIn(page, server);
      for (const route of ROUTES) {
        await page.goto(route);
        await expect(nav(page)).toBeVisible();
        await page.waitForTimeout(500); // settle time is the point of this test
        const transforms = await page.evaluate(() => {
          const els = [...document.querySelectorAll('main > *'), ...document.querySelectorAll('.app, .main')];
          return els.map((el) => `${el.tagName.toLowerCase()}.${el.className}: ${getComputedStyle(el).transform}`);
        });
        expect(transforms.length).toBeGreaterThan(0);
        for (const t of transforms) expect(t, route).toMatch(/: none$/);
      }
    });
  });
}
