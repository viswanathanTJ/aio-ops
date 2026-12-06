// Fails when the built app would trip the server CSP (`style-src 'self'`, no unsafe-inline):
// no <style> or style="…" in index.html, and no style="…" inside HTML strings in build JS,
// except SvelteKit's full-document fallback error page string and its route announcer, which is allowed only because an external CSS rule covers it.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const build = resolve(dirname(fileURLToPath(import.meta.url)), '../build');

function* walk(dir) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) yield* walk(p);
    else yield p;
  }
}

const problems = [];
const html = readFileSync(join(build, 'index.html'), 'utf8');
if (/<style[\s>]/i.test(html)) problems.push('index.html contains a <style> element');
if (/\sstyle\s*=/i.test(html)) problems.push('index.html contains a style= attribute');

const files = [...walk(build)];
const css = files.filter((f) => f.endsWith('.css')).map((f) => readFileSync(f, 'utf8')).join('\n');
// The minifier may reorder declarations and drop the `#`, so check the block's declarations.
const block = css.match(/svelte-announcer\s*\{([^}]*)\}/)?.[1] ?? '';
const announcerCovered = ['position:absolute', 'clip-path:inset(50%)', 'overflow:hidden', 'width:1px', 'height:1px'].every(
  (d) => block.replace(/\s/g, '').includes(d)
);

const announcerAttr = /^style="position: absolute; left: 0; top: 0; clip: rect\(0 0 0 0\); clip-path: inset\(50%\); overflow: hidden; white-space: nowrap; width: 1px; height: 1px"/;
for (const f of files.filter((f) => f.endsWith('.js'))) {
  const text = readFileSync(f, 'utf8');
  for (const m of text.matchAll(/<style[\s>]/gi)) {
    // SvelteKit's fallback error page is a full-document string (`<!doctype html>…`) served as its own
    // response; it is never inserted into the app DOM.
    if (text.slice(Math.max(0, m.index - 400), m.index).includes('<!doctype html>')) continue;
    problems.push(`${relative(build, f)}: <style> element in a string at offset ${m.index}`);
  }
  for (const m of text.matchAll(/\sstyle\s*=\s*\\?["']/g)) {
    const rest = text.slice(m.index + 1, m.index + 400);
    if (announcerAttr.test(rest) && text.slice(m.index - 120, m.index).includes('svelte-announcer')) {
      if (!announcerCovered) problems.push('svelte-announcer inline style is not covered by an external #svelte-announcer CSS rule');
      continue;
    }
    problems.push(`${relative(build, f)}: inline style= in an HTML string: ${rest.slice(0, 80)}`);
  }
}

if (problems.length) {
  console.error(`CSP check failed:\n${problems.join('\n')}`);
  process.exit(1);
}
console.log('CSP check passed (no inline styles except the covered svelte-announcer).');
