# lib/brand

The AIO Ops design system. Build new UI with these components and the `--b-*` tokens from `lib/styles/brand.css`. Import from `#lib/brand/index.ts`.

## Exports

Components (props are exact; `children` is a Svelte snippet):

- `Button`: `{ variant?: 'primary'|'ghost'|'danger'|'link'; type?: 'button'|'submit'; busy?: boolean; disabled?: boolean; icon?: string; href?: string; onclick?: (e: MouseEvent) => void; children }`
- `Pair`: `{ children }` (two buttons side by side in two columns, at every width, as in the mockup)
- `Field`: `{ id: string; label: string; optional?: boolean; hint?: string; error?: string; children }` (wires `aria-describedby` and `aria-invalid` onto the child element carrying `id`)
- `Note`: `{ kind: 'info'|'ok'|'bad'|'warn'|'run'; icon?: string; children }`
- `Badge`: `{ kind?: 'accent'|'ok'|'warn'|'err'; icon: string }`
- `Chip`: `{ dot?: boolean; children }`
- `Mark`: no props (logo)
- `BrandShell`: `{ wide?: boolean; foot?: Snippet; children }` (pre-login page frame with theme toggle)
- `Steps`: `{ current: string; direction?: 'forward'|'back'; children }` (children carry `data-step="id"`; render every `data-step` child and let `Steps` hide the others: do not wrap them in `{#if}`)
- `Progress`: `{ value: number; max: number; label: string }`
- `OptionGroup<T extends string>`: `{ label: string; options: { value: T; title: string; sub?: string }[]; value: T (bindable) }`
- `SuccessCheck`: `{ size?: 72|88; sparks?: boolean }`
- `Kv`: `{ rows: [string, string, boolean?][] }` (label, value, mono)
- `CodeGrid`: `{ codes: string[]; label?: string }` (a `role="list"` named by `label`, default "Recovery codes" from `access.brand.codesLabel`; each code is a `listitem`)
- `CopyLine`: `{ label?: string; value: string; copiedMsg: string; mono?: boolean }` (toasts `copiedMsg` on success; if the clipboard rejects, toasts `access.brand.copyFailed` instead)
- `Toaster`: no props. Mounted once by the root layout (`routes/+layout.svelte`); do not mount it again. `toast()` renders into it.

Functions and actions:

- `toast(msg: string, action?: { label: string; run: () => void }): void`. Also `hideToast(): void` and `toasts` (state).
  - A toast with an `action` stays 8 s (4 s without), with no pause-on-hover or pause-on-focus yet. The first lane that uses `action` must add both (WCAG 2.2.1).
  - Toasts are not visible while a modal `<dialog>` is open: the dialog is in the top layer, above the toast. Show the toast after the dialog closes, or report inside the dialog.
- `stackTable(table: HTMLTableElement)` action: `use:stackTable`.
- `autoStackTables(root: HTMLElement)` action. AppShell applies it to `<main>`.
- `copyId(el: HTMLElement, value?: string)` action: `use:copyId={value}`. Toasts `access.brand.copied` on success and `access.brand.copyFailed` if the clipboard rejects.
- `installKeyboardOffset(win: Window = window): () => void`, imported from `#lib/brand/keyboard.ts` and not re-exported by `index.ts` (sets `--kb` on `<html>` while the on-screen keyboard is open; returns the uninstall function).
- `brandIcons`: list of `{ icon: string }` literals that keep prop-only icons in the font subset.

Drawer (`lib/components/drawer.svelte.ts`):

- `drawer`: `{ open: boolean (getter); show(); hide(); toggle() }`
- `swipeToClose(node: HTMLElement, onClose?: () => void)` action: closes after a leftward drag of more than 60 px.

## Rules

- Use `lib/brand` and the `--b-*` tokens. Do not hard-code colors, radii or spacing.
- Motion durations are `--dur-1..4` (150/200/300/420 ms): 1 press and hover; 2 fades, steps and toasts; 3 sheets, drawers and dialogs; 4 progress fill and celebration.
- Animate only `transform` and `opacity`. On layout containers use fill-mode `backwards`; never `both` or `forwards`. Allowlisted exceptions (`scripts/motion-allowlist.txt`): `b-ring` (box-shadow), `b-draw` (SVG stroke, the one `forwards`), `.collapse-rows` (grid-template-rows) and NavRail `.panel` (discrete visibility flip).
- `scripts/check-motion.sh` runs in CI (`ci-m0d.yml`). Run it locally with `make m0d-check`.
- Touch targets are at least 44 px (inline links in sentences are exempt).
- Any `<dialog>` opened with `showModal()` becomes a bottom sheet at 760 px and below, automatically (no class needed). Put its buttons in an `.actions` row; the row is sticky and the sheet lifts above the on-screen keyboard.
- Every table inside AppShell's `<main>` stacks into cards at 760 px and below (`autoStackTables`). Opt out with `class="tbl-scroll"` on the table inside `<div class="tbl-wrap">`. Outside AppShell, use `use:stackTable`. Do not use `colspan` except for detail rows.
- Use `use:copyId` on long ids and hostnames.
- New fields carry `type`, `inputmode`, `autocomplete` and `enterkeyhint`. Inputs are 16 px so iOS does not zoom.
- Breakpoints: drawer at 900 px and below; phone at 760 px and below; touch sizing at `(max-width:760px), (pointer:coarse) and (max-width:1100px)`; at 420 px and below the TopBar agent tag label becomes sr-only (the dot stays).
- CSP is `style-src 'self'`: no `style=` attributes and no `{@html}`. Set CSS variables with `el.style.setProperty` and remove the `style` attribute when you clear the last property.
  - `data-brand-dynamic`: every element that a brand component styles at run time with `setProperty` carries this attribute (the `Progress` bar, each `CodeGrid` code, each `SuccessCheck` spark). Put it on any element of your own that you style with `setProperty`.
  - Gotcha: the frozen e2e `shell.spec.ts` currently requires that on the dashboard no element except `#svelte-announcer` has a `style` attribute. M0d-4 will amend that assertion to also allow elements marked `data-brand-dynamic`. Until it lands, do not render `Progress`, `CodeGrid` or `SuccessCheck` on the dashboard.
- Use only example data (`ops.example.com`, `203.0.113.x`). No personal domains.

## Icons

- The font subset is collected from source by `web/scripts/icons-lib.mjs`. It recognises `<Icon name="literal" />`, `<Icon name={x.icon} />` and `icon: 'literal'`.
- An icon passed as a prop must also appear as an `icon: 'name'` literal somewhere, for example in your own list, as in `lib/brand/icons.ts`.
- Then run `cd web && npm run icons` and commit `src/lib/fonts/icons.json` and `material-symbols-subset.woff2`. `npm run check:icons` (CI) fails when they are stale.

## Mobile e2e

- Helpers are in `e2e/tests/m0d-mobile.ts`: `mobile(name)` gives a phone device profile, `navTo(page, name)` clicks a nav link and opens the drawer first when needed.
- At 900 px and below the nav links are behind the "Menu" button, inside the nav landmark.
- Build the binary first (`make e2e` does), then run the whole suite at phone sizes (Pixel 7, iPhone 14 and 360 px) with `make m0d-e2e-mobile`; CI runs it too. Set `M0D_E2E_SPECS=tests/m0d-` to run only the M0d specs. Specs that open a page through the nav must use `navTo(page, name)` from `e2e/fixtures/helpers.ts` (contracts §h.4 amendment), never a direct nav-link click.
