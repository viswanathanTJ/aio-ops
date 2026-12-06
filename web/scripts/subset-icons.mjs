// Subsets the full Material Symbols Rounded font to the icons used in src/.
// Icon names are collected by icons-lib.mjs (supported patterns documented there); `--check` verifies
// the committed subset and icons.json are current. The step also writes src/lib/fonts/icons.json.
// Steps: pin the font to the weight we use, prune unused ligatures, then pyftsubset.
// Requires fonttools + brotli (`pip install fonttools brotli`); `pyftsubset` must be on PATH.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { collectIcons } from './icons-lib.mjs';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const src = resolve(root, 'src');
const full = resolve(root, 'node_modules/material-symbols/material-symbols-rounded.woff2');
const out = resolve(src, 'lib/fonts/material-symbols-subset.woff2');

const check = process.argv.includes('--check');
const manifest = resolve(src, 'lib/fonts/icons.json');
const { names: sorted, errors } = collectIcons(src);
if (errors.length) {
  console.error(errors.join('\n'));
  process.exit(1);
}
if (sorted.length === 0) {
  console.error('No icon names found in src/.');
  process.exit(1);
}

if (check) {
  const problems = [];
  let recorded = [];
  try {
    recorded = JSON.parse(readFileSync(manifest, 'utf8'));
  } catch {
    problems.push('icons.json is missing or unreadable');
  }
  if (JSON.stringify(recorded) !== JSON.stringify(sorted)) {
    problems.push(`icons.json lists [${recorded}] but src/ uses [${sorted}]`);
  }
  const have = JSON.parse(
    execFileSync('python3', [resolve(root, 'scripts/list_ligatures.py'), out], { encoding: 'utf8' })
  );
  const missing = sorted.filter((n) => !have.includes(n));
  if (missing.length) problems.push(`subset font lacks ligatures for: ${missing.join(', ')}`);
  if (problems.length) {
    console.error(`Icon subset is stale; run \`npm run icons\`.\n${problems.join('\n')}`);
    process.exit(1);
  }
  console.log(`Icon subset is up to date (${sorted.length} icons).`);
  process.exit(0);
}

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
writeFileSync(manifest, JSON.stringify(sorted, null, 2) + '\n');
console.log(`Subset ${sorted.length} icons: ${sorted.join(', ')}`);
