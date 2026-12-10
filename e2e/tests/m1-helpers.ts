// Owned by M1 (contracts §h). Other lanes: do not edit.
// Shared helpers for the M1a observe specs (m1-overview.spec.ts, m1-metrics.spec.ts).
import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import type { CspViolation } from '../fixtures/helpers.ts';
import type { collectCspViolations } from '../fixtures/server.ts';

type Csp = Awaited<ReturnType<typeof collectCspViolations>>;

interface DiskRow {
  mount: string;
  used_pct: number;
}

/**
 * Waits until `/api/health` reports the agent `status`. The pages read health once on mount, so
 * a test waits here first and then loads the page once, instead of reloading until it shows.
 */
export async function waitForAgent(page: Page, status: 'up' | 'down'): Promise<void> {
  await expect
    .poll(
      async () => {
        const res = await page.request.get('/api/health');
        return res.ok() ? ((await res.json()) as { agent: string }).agent : `http ${res.status()}`;
      },
      { timeout: 20_000, intervals: [500] }
    )
    .toBe(status);
}

/**
 * Waits until the server's last `DiskUsage` answer (`/api/metrics/disks`, signed in) satisfies
 * `ok`. The disk tick runs every 60 s of real time, so callers allow about 70 s. `/metrics` reads
 * the disk list once per visit, so this runs before navigating there.
 */
export async function waitForDisks(page: Page, ok: (disks: DiskRow[]) => boolean): Promise<void> {
  await expect
    .poll(
      async () => {
        const res = await page.request.get('/api/metrics/disks');
        if (!res.ok()) return false;
        return ok((await res.json()) as DiskRow[]);
      },
      { timeout: 75_000, intervals: [1000] }
    )
    .toBe(true);
}

export const hasRootDisk = (disks: DiskRow[]) => disks.some((d) => d.mount === '/');
export const rootNearFull = (disks: DiskRow[]) => disks.some((d) => d.mount === '/' && d.used_pct > 90);

// The one accepted exception, as in a11y.spec.ts: SvelteKit's route announcer carries an inline
// style on full page loads. `unexpectedInlineStyles()` proves no other element got one.
const isAnnouncerStyleBlock = (v: CspViolation) =>
  v.source === 'event'
    ? v.violatedDirective.startsWith('style-src') && v.blockedURI === 'inline' && v.sourceFile.includes('/_app/immutable/')
    : /^Applying inline style violates/.test(v.sample);

/** No CSP violation (bar the announcer's) and no inline style (bar the two documented exemptions). */
export function expectCleanCsp(csp: Csp, label: string): void {
  expect(csp.all().filter((v) => !isAnnouncerStyleBlock(v)), `CSP violations on ${label}`).toEqual([]);
  // Brand components set CSS variables through the CSSOM (`el.style.setProperty('--p', ...)`, the
  // one way the CSP rules allow). That shows up as a style attribute holding only custom properties.
  const cssVarsOnly = (entry: string) => /style="(\s*--[\w-]+:[^;"]*;)+\s*"$/.test(entry);
  expect(csp.unexpectedInlineStyles().filter((e) => !cssVarsOnly(e)), `inline styles on ${label}`).toEqual([]);
}

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];

/** Every serious or critical axe violation on the current page. */
export async function expectAxeClean(page: Page, label: string): Promise<void> {
  const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const bad = violations
    .filter((v) => v.impact === 'serious' || v.impact === 'critical')
    .map((v) => `${v.id} (${v.impact}): ${v.help} [${v.nodes.map((n) => n.target.join(' ')).join(' | ')}]`);
  expect(bad, `axe on ${label}`).toEqual([]);
}

/** `document.documentElement.scrollWidth`, which must not exceed the nominal viewport width. */
export const scrollWidth = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth);

/**
 * Visible buttons (and button-styled links, tabs and radios) in `main` smaller than 44 x 44 CSS px,
 * and how many were measured. Inline links inside sentences are skipped, as in m0d-shell.spec.ts.
 */
export async function smallTargets(page: Page): Promise<{ checked: number; small: string[] }> {
  return page.evaluate(() => {
    const out: string[] = [];
    let checked = 0;
    for (const el of document.querySelectorAll<HTMLElement>('main button, main a.btn, main [role=tab], main [role=radio]')) {
      if (el.closest('p')) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (getComputedStyle(el).visibility === 'hidden') continue;
      checked++;
      if (r.height < 44 - 0.5 || r.width < 44 - 0.5) {
        out.push(`${el.tagName.toLowerCase()}.${el.className} "${(el.textContent ?? '').trim().slice(0, 30)}" ${r.width.toFixed(1)}x${r.height.toFixed(1)}`);
      }
    }
    return { checked, small: out };
  });
}
