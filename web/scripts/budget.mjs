// Fails when the gzipped JS+CSS that build/index.html loads reaches 300 KB. Fonts are excluded.
import { readFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const LIMIT = 300 * 1024;
const build = resolve(dirname(fileURLToPath(import.meta.url)), '../build');
const html = readFileSync(resolve(build, 'index.html'), 'utf8');

const refs = new Set();
// Entry assets referenced from index.html (href/src/import/modulepreload).
for (const m of html.matchAll(/(?:href|src)="\.?\/?(_app\/immutable\/[^"]+\.(?:js|css))"/g)) refs.add(m[1]);
for (const m of html.matchAll(/import\(\s*"\.?\/?(_app\/immutable\/[^"]+\.js)"/g)) refs.add(m[1]);

// Follow static imports and dynamic imports of the entry chunks that load on first paint.
const queue = [...refs];
const seen = new Set();
let total = 0;
while (queue.length) {
  const rel = queue.pop();
  if (seen.has(rel)) continue;
  seen.add(rel);
  const buf = readFileSync(resolve(build, rel));
  total += gzipSync(buf).length;
  if (rel.endsWith('.js')) {
    const text = buf.toString('utf8');
    // Static `import … from "./x.js"` / `import "./x.js"` and `export … from` are always loaded.
    for (const m of text.matchAll(/(?:from|import)\s*["'](\.{1,2}\/[^"']+\.js)["']/g)) {
      queue.push(posix.normalize(posix.join(posix.dirname(rel), m[1])));
    }
  }
}
const kb = (n) => (n / 1024).toFixed(1);
console.log(`First-load JS+CSS: ${kb(total)} KB gzipped across ${seen.size} files (limit ${kb(LIMIT)} KB).`);
if (total >= LIMIT) {
  console.error('Budget exceeded.');
  process.exit(1);
}
