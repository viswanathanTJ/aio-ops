// Copies the needed woff2 files (Material Symbols is subset separately by subset-icons.mjs) and license texts from npm font packages into src/lib/fonts/.
// The results are committed; run `npm run fonts` after bumping a font package.
import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const nm = resolve(root, 'node_modules');
const dest = resolve(root, 'src/lib/fonts');
mkdirSync(resolve(dest, 'LICENSES'), { recursive: true });

const files = [
  ['@fontsource-variable/roboto-flex/files/roboto-flex-latin-wght-normal.woff2', 'roboto-flex-latin.woff2'],
  ['@fontsource/roboto-mono/files/roboto-mono-latin-400-normal.woff2', 'roboto-mono-latin-400.woff2'],
  ['@fontsource/roboto-mono/files/roboto-mono-latin-500-normal.woff2', 'roboto-mono-latin-500.woff2']
];
const licenses = [
  ['@fontsource-variable/roboto-flex/LICENSE', 'Roboto-Flex-OFL-1.1.txt'],
  ['@fontsource/roboto-mono/LICENSE', 'Roboto-Mono-OFL-1.1.txt'],
  ['material-symbols/LICENSE', 'Material-Symbols-Apache-2.0.txt']
];
for (const [src, name] of files) copyFileSync(resolve(nm, src), resolve(dest, name));
for (const [src, name] of licenses) copyFileSync(resolve(nm, src), resolve(dest, 'LICENSES', name));
console.log('Fonts copied.');
