// Subsets the full Material Symbols Rounded font to the icons used in src/.
// Icon names are collected from `<Icon name="…">` and `icon: '…'` literals.
// Steps: pin the font to the weight we use, prune unused ligatures, then pyftsubset.
// Requires fonttools + brotli (`pip install fonttools brotli`); `pyftsubset` must be on PATH.
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const src = resolve(root, 'src');
const full = resolve(root, 'node_modules/material-symbols/material-symbols-rounded.woff2');
const out = resolve(src, 'lib/fonts/material-symbols-subset.woff2');

function* walk(dir) {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(svelte|ts)$/.test(entry) && !/\.test\.ts$/.test(entry)) yield p;
  }
}

const names = new Set();
const patterns = [/<Icon\s+[^>]*?name="([a-z0-9_]+)"/g, /\bicon:\s*'([a-z0-9_]+)'/g];
for (const file of walk(src)) {
  const text = readFileSync(file, 'utf8');
  for (const re of patterns) for (const m of text.matchAll(re)) names.add(m[1]);
}
if (names.size === 0) {
  console.error('No icon names found in src/.');
  process.exit(1);
}
const sorted = [...names].sort();
const work = mkdtempSync(join(tmpdir(), 'aio-ops-icons-'));
try {
  const pinned = join(work, 'pinned.woff2');
  const pruned = join(work, 'pruned.woff2');
  // The UI only uses weight 400 at the default grade/optical size; FILL stays variable.
  execFileSync(
    process.env.FONTTOOLS ?? 'fonttools',
    ['varLib.instancer', full, 'wght=400', 'GRAD=0', 'opsz=24', `--output=${pinned}`],
    { stdio: 'inherit' }
  );
  execFileSync('python3', [resolve(root, 'scripts/prune_ligatures.py'), pinned, pruned, ...sorted], {
    stdio: 'inherit'
  });
  execFileSync(
    process.env.PYFTSUBSET ?? 'pyftsubset',
    [
      pruned,
      `--text=${sorted.join(' ')}`,
      '--layout-features=*',
      '--flavor=woff2',
      `--output-file=${out}`
    ],
    { stdio: 'inherit' }
  );
} finally {
  rmSync(work, { recursive: true, force: true });
}
console.log(`Subset ${sorted.length} icons: ${sorted.join(', ')}`);
