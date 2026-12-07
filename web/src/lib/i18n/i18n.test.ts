import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { en, t } from './en';
import { access } from './en/access';
import { backup } from './en/backup';
import { core } from './en/core';
import { deploy } from './en/deploy';
import { observe } from './en/observe';
import { vault } from './en/vault';
import { en_v001 } from './en.v0.0.1.snapshot';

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

  describe('per-lane files', () => {
    const lanes: Record<string, [Record<string, string>, string]> = {
      observe: [observe, 'observe.'],
      deploy: [deploy, 'deploy.'],
      vault: [vault, 'vault.'],
      backup: [backup, 'backups.'],
      access: [access, 'access.']
    };

    it('no key appears in two files', () => {
      const all = [core, observe, deploy, vault, backup, access] as Record<string, string>[];
      const keys = all.flatMap((o) => Object.keys(o));
      expect(keys.filter((k, i) => keys.indexOf(k) !== i)).toEqual([]);
      expect(Object.keys(en).length).toBe(keys.length);
    });

    for (const [name, [obj, prefix]] of Object.entries(lanes)) {
      it(`every ${name} key starts with ${prefix}`, () => {
        expect(Object.keys(obj).filter((k) => !k.startsWith(prefix))).toEqual([]);
      });
    }

    it('access_keys_present', () => {
      expect(en['access.setup.done.ip']).toContain('{ip}');
      expect(en['access.passkey.detail.NotAllowedError']).toBe(
        'Cancelled, or no passkey for this site on this device. Try another way, or a passkey from another device.'
      );
    });

    it('en/core.ts equals the v0.0.1 en object', () => {
      // nav.dashboard may be relabelled by M1 (contracts §h); it must still exist.
      expect(core).toHaveProperty('nav.dashboard');
      const without = (o: Record<string, string>) =>
        Object.fromEntries(Object.entries(o).filter(([k]) => k !== 'nav.dashboard'));
      expect(without(core)).toEqual(without(en_v001));
    });
  });
});
