import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { en, t } from './en';

const src = resolve(__dirname, '../..');

function* walk(dir: string): Generator<string> {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(svelte|ts)$/.test(entry) && !/\.test\.ts$/.test(entry)) yield p;
  }
}

describe('i18n', () => {
  it('has every t() key used in src/', () => {
    const missing: string[] = [];
    let used = 0;
    for (const file of walk(src)) {
      const text = readFileSync(file, 'utf8');
      for (const m of text.matchAll(/\bt\(\s*['"]([^'"]+)['"]/g)) {
        used++;
        if (!(m[1] in en)) missing.push(`${file}: ${m[1]}`);
      }
    }
    expect(used).toBeGreaterThan(0);
    expect(missing).toEqual([]);
  });

  it('recoveryLeft has a singular form', () => {
    expect(en['banner.recoveryLeft.one']).toBe('1 recovery code left');
    expect(t('banner.recoveryLeft', { n: 3 })).toBe('3 recovery codes left');
  });

  it('fills placeholders', () => {
    expect(t('app.version', { version: '1.2.3' })).toBe('Version 1.2.3');
  });
});
