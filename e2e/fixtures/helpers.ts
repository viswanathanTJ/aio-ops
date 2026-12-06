import { expect, test, type Page } from '@playwright/test';

const armedChecks = new Map<string, Array<() => void>>();

/** Runs (and clears) the checks armed by the current test; called by the auto fixture in server.ts. */
export function runArmedChecks(testId: string): void {
  const checks = armedChecks.get(testId) ?? [];
  armedChecks.delete(testId);
  for (const check of checks) check();
}

/**
 * Arms the check for the current test: call before navigating. When the test ends, it fails if
 * any http(s) request went to a host other than `localhost` (`data:` and `blob:` URLs never leave
 * the browser). Nothing to call afterwards.
 */
export function expectNoThirdPartyRequests(page: Page): void {
  const external: string[] = [];
  page.on('request', (req) => {
    const url = new URL(req.url());
    if ((url.protocol === 'http:' || url.protocol === 'https:') && url.hostname !== 'localhost') {
      external.push(req.url());
    }
  });
  const id = test.info().testId;
  armedChecks.set(id, [
    ...(armedChecks.get(id) ?? []),
    () => expect(external, 'requests to hosts other than localhost').toEqual([])
  ]);
}

export interface CspViolation {
  source: 'event' | 'console';
  /** `violatedDirective` for events; empty for console messages. */
  violatedDirective: string;
  blockedURI: string;
  /** The `sample` of the event, or the console message text. */
  sample: string;
  sourceFile: string;
}

/**
 * A regex that matches `template` (an `en` string with `{name}` placeholders) with each
 * placeholder standing for any text: for names the page fills in at run time. Not anchored, so it
 * also finds the template inside a longer text.
 */
export function templateRegex(template: string, flags?: string): RegExp {
  const literal = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(template.split(/\{\w+\}/).map(literal).join('.+'), flags);
}

/**
 * Await before navigating. Records `securitypolicyviolation` events (they survive navigations) and
 * console errors that mention the Content Security Policy.
 */
export async function collectCspViolations(
  page: Page
): Promise<{ all: () => CspViolation[]; unexpectedInlineStyles: () => string[] }> {
  const styled: string[] = [];
  await page.exposeFunction('__aioInlineStyle', (what: string) => styled.push(what));
  const found: CspViolation[] = [];
  await page.exposeFunction('__aioCspViolation', (v: Omit<CspViolation, 'source'>) => {
    found.push({ source: 'event', ...v });
  });
  await page.addInitScript(() => {
    // Records every element that gets (or arrives with) a `style` attribute, with its id. The
    // route announcer (#svelte-announcer) is the one known case; a script that positions an
    // element through the CSSOM marks it `data-cssom-style` to say so. Anything else is reported.
    const report = (window as unknown as Record<string, (v: string) => void>).__aioInlineStyle;
    const check = (el: Element) => {
      if (el.id === 'svelte-announcer' || el.hasAttribute('data-cssom-style')) return;
      report(`${el.tagName.toLowerCase()}#${el.id}.${el.className} style="${el.getAttribute('style')}"`);
    };
    new MutationObserver((records) => {
      for (const r of records) {
        if (r.type === 'attributes') check(r.target as Element);
        else {
          for (const n of r.addedNodes) {
            if (!(n instanceof Element)) continue;
            if (n.hasAttribute('style')) check(n);
            n.querySelectorAll('[style]').forEach(check);
          }
        }
      }
    }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['style'] });
    document.addEventListener('securitypolicyviolation', (e) => {
      (window as unknown as Record<string, (v: unknown) => void>).__aioCspViolation({
        violatedDirective: e.violatedDirective,
        blockedURI: e.blockedURI,
        sample: e.sample,
        sourceFile: e.sourceFile
      });
    });
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error' && /content security policy/i.test(msg.text())) {
      found.push({ source: 'console', violatedDirective: '', blockedURI: '', sample: msg.text(), sourceFile: '' });
    }
  });
  return { all: () => [...found], unexpectedInlineStyles: () => [...styled] };
}
