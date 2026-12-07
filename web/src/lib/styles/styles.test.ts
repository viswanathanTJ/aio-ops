import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name: string) => readFileSync(join(dir, name), 'utf8');
// Normalise comments, whitespace, hex case and leading zeros ("0.01ms" -> ".01ms") so
// prettier formatting never matters. Expected strings below are written in normalised form.
const squash = (s: string) =>
  s
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\s+/g, '')
    .replace(/#[0-9a-fA-F]{3,8}/g, (h) => h.toUpperCase())
    .replace(/(^|[^\d])0\./g, '$1.');

describe('brand tokens', () => {
  const brand = squash(read('brand.css'));

  it('brand_tokens_match_mockup', () => {
    expect(brand).toContain('--b-accent:#8B8CFF');
    expect(brand).toContain('--b-h:52px');
    expect(brand).toContain('--b-r-ctl:14px');
    expect(brand).toContain('--b-ease:cubic-bezier(.2,.8,.2,1)');
    expect(brand).toContain('--b-ease-spring:cubic-bezier(.34,1.56,.64,1)');
  });

  it('light_theme_uses_data_theme_selector_and_media_block', () => {
    expect(brand).toMatch(/:root\[data-theme='light'\]\{[^}]*--b-accent:#4F46E5/);
    expect(brand).toMatch(
      /@media\(prefers-color-scheme:light\)\{:root:not\(\[data-theme='dark'\]\)\{[^}]*--b-accent:#4F46E5/,
    );
    expect(brand).not.toContain('html.light');
  });
});

describe('motion system', () => {
  const motion = squash(read('motion.css'));

  it('motion_tokens_single_source', () => {
    for (const v of ['--dur-1:150ms', '--dur-2:200ms', '--dur-3:300ms', '--dur-4:420ms']) {
      expect(motion).toContain(v);
    }
    expect(motion).toContain('--ease-out:var(--b-ease)');
    expect(motion).toContain('--ease-emph:cubic-bezier(.05,.7,.1,1)');
    expect(motion).toContain('--ease-emph-in:cubic-bezier(.3,0,.8,.15)');
    for (const k of ['b-in', 'b-in-back', 'b-pop', 'b-draw', 'b-ring', 'b-float', 'b-spark', 'b-spin']) {
      expect(motion).toContain(`@keyframes${k}{`);
    }
  });

  it('reduced_motion_block_present', () => {
    expect(motion).toContain('@media(prefers-reduced-motion:reduce){');
    expect(motion).toContain('animation-duration:.01ms!important');
    expect(motion).toContain('transition-duration:.01ms!important');
    expect(motion).toContain('.b-checkpath{stroke-dashoffset:0');
    // exactly one reduced-motion block lives in each styles file that has one; m3.css lost its own
    expect(squash(read('m3.css'))).not.toContain('0.001ms');
    expect(squash(read('m3.css'))).not.toContain('.001ms');
  });

  it('no_fill_mode_both_or_forwards', () => {
    // Only exception: the one-shot SVG `.b-check path` draw (not a layout container).
    const files = readdirSync(dir).filter((f) => f.endsWith('.css'));
    for (const f of files) {
      const css = read(f).replace(/\/\*[\s\S]*?\*\//g, '');
      const decls = css.match(/animation(?:-fill-mode)?\s*:[^;}]*/g) ?? [];
      for (const d of decls) {
        if (/\b(both|forwards)\b/.test(d)) {
          expect.soft(d, `${f}: ${d}`).toContain('b-draw');
        }
      }
    }
  });
});
