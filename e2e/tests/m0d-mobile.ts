// Owned by M0d. Phone device profiles for the frozen Chromium project, plus drawer helpers.
//
// Spike finding (see m0d-mobile-spike.spec.ts): under the full Pixel 7 profile with
// `isMobile: true` in Chromium, CDP virtual authenticators (`addAuthenticator`) and `ensureOwner`
// work, so no `isMobile: false` fallback is needed here.
import { devices, expect, type Page } from '@playwright/test';
import { en } from '../../web/src/lib/i18n/en.ts';

export type PhoneName = 'Pixel 7' | 'iPhone 14' | 'Phone 360';

/** The narrowest phone the spec names (360 CSS px): the Pixel 7 profile at 360 x 780. */
const PHONE_360 = { ...devices['Pixel 7'], viewport: { width: 360, height: 780 }, screen: { width: 360, height: 780 } };

function profile(name: PhoneName) {
  return name === 'Phone 360' ? PHONE_360 : devices[name];
}

/** The device profile without `defaultBrowserType`, so it can run inside the Chromium project. */
export function mobile(name: PhoneName): Omit<(typeof devices)[string], 'defaultBrowserType'> {
  const { defaultBrowserType: _ignored, ...rest } = profile(name);
  return rest;
}

/** The nominal CSS width of the device (emulated mobile grows `innerWidth`). */
export function nominalWidth(name: PhoneName): number {
  return profile(name).viewport.width;
}

export const nav = (page: Page) => page.getByRole('navigation', { name: en['nav.label'] });
export const hamburger = (page: Page) => page.locator('nav.rail button.hamburger');

/** Opens the drawer when the hamburger is visible and the drawer is closed. */
export async function openDrawer(page: Page): Promise<void> {
  const burger = hamburger(page);
  if (!(await burger.isVisible())) return;
  if ((await burger.getAttribute('aria-expanded')) === 'true') return;
  await burger.click();
  await expect(burger).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('nav.rail.open')).toHaveCount(1);
}

/** Clicks the nav link `name` (a translated label), opening the drawer first when needed. */
export async function navTo(page: Page, name: string): Promise<void> {
  await openDrawer(page);
  await nav(page).getByRole('link', { name, exact: true }).click();
}
