import AxeBuilder from '@axe-core/playwright';
import { en } from '../../web/src/lib/i18n/en.ts';
import { expect, test } from '../fixtures/server.ts';

for (const scheme of ['light', 'dark'] as const) {
  test(`sign-in page renders and is accessible (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/signin');
    await expect(page).toHaveTitle(`${en['signin.title']} · ${en['app.name']}`);
    await expect(page.getByRole('button', { name: en['signin.passkey'] })).toBeVisible();
    await expect(page.getByRole('button', { name: en['signin.recovery.link'] })).toBeVisible();
    await page.getByRole('button', { name: en['signin.password.link'] }).click();
    await expect(page.getByRole('heading', { name: en['signin.title'] })).toBeFocused();
    await page.waitForLoadState('networkidle');
    const { violations } = await new AxeBuilder({ page }).analyze();
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(blocking.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`)).toEqual([]);
  });
}
