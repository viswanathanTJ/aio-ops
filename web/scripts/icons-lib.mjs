// Shared icon-name collector for subset-icons.mjs.
// Supported patterns (anything else fails loudly):
//   <Icon name="literal" />          static name
//   icon: 'literal'                  entries of an icon list (data)
//   <Icon name={x.icon} />           dynamic name backed by `icon: '…'` literals
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

function* walk(dir) {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(svelte|ts)$/.test(entry) && !/\.test\.ts$/.test(entry)) yield p;
  }
}

/** Returns { names: string[] (sorted), errors: string[] }. */
export function collectIcons(src) {
  const names = new Set();
  const errors = [];
  for (const file of walk(src)) {
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(/<Icon\b([^>]*?)\/?>/g)) {
      const attrs = m[1];
      const lit = attrs.match(/\bname="([a-z0-9_]+)"/);
      if (lit) names.add(lit[1]);
      else if (!/\bname=\{\s*[A-Za-z_$][\w$]*\.icon\s*\}/.test(attrs)) {
        errors.push(`${file}: unsupported <Icon> usage: <Icon${attrs.trimEnd()}>`);
      }
    }
    for (const m of text.matchAll(/\bicon:\s*'([a-z0-9_]+)'/g)) names.add(m[1]);
  }
  return { names: [...names].sort(), errors };
}
