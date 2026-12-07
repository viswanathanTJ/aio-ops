<script lang="ts">
  import type { Snippet } from "svelte";
  import { t } from "#lib/i18n/en.ts";

  const p: {
    id: string;
    label: string;
    optional?: boolean;
    hint?: string;
    error?: string;
    children: Snippet;
  } = $props();

  let wrap: HTMLElement | undefined = $state();

  // A child snippet's input cannot receive attributes from here, so wire the
  // a11y attributes onto the element carrying `id` inside the wrapper. Merges
  // with existing tokens, removes only what it added, and follows late mounts.
  $effect(() => {
    const root = wrap;
    const id = p.id;
    if (!root) return;
    const tokens = [p.hint ? `${id}-hint` : "", p.error ? `${id}-err` : ""].filter(
      Boolean,
    );
    const invalid = Boolean(p.error);
    let current: Element | null = null;
    let added: string[] = [];
    let setInvalid = false;

    const unwire = () => {
      if (current) {
        const left = (current.getAttribute("aria-describedby") ?? "")
          .split(/\s+/)
          .filter((t) => t && !added.includes(t));
        if (left.length) current.setAttribute("aria-describedby", left.join(" "));
        else current.removeAttribute("aria-describedby");
        if (setInvalid) current.removeAttribute("aria-invalid");
      }
      current = null;
      added = [];
      setInvalid = false;
    };
    const wire = () => {
      const el = root.querySelector(`#${CSS.escape(id)}`);
      if (el === current) return;
      unwire();
      if (!el) return;
      current = el;
      const existing = (el.getAttribute("aria-describedby") ?? "")
        .split(/\s+/)
        .filter(Boolean);
      added = tokens.filter((t) => !existing.includes(t));
      if (added.length) {
        el.setAttribute("aria-describedby", [...existing, ...added].join(" "));
      }
      if (invalid && !el.hasAttribute("aria-invalid")) {
        el.setAttribute("aria-invalid", "true");
        setInvalid = true;
      }
    };

    wire();
    const mo = new MutationObserver(wire);
    mo.observe(root, { childList: true, subtree: true });
    return () => {
      mo.disconnect();
      unwire();
    };
  });
</script>

<div class="b-field" bind:this={wrap}>
  <label for={p.id}>
    {p.label}{#if p.optional}&nbsp;<em>{t("access.brand.optional")}</em>{/if}
  </label>
  {@render p.children()}
  {#if p.hint}<div class="b-hint" id="{p.id}-hint">{p.hint}</div>{/if}
  {#if p.error}<div class="b-err" id="{p.id}-err">{p.error}</div>{/if}
</div>

<style>
  .b-field {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
  }
  label {
    font-size: var(--b-t-sm);
    font-weight: 500;
    color: var(--b-ink-2);
  }
  label em {
    font-style: normal;
    color: var(--b-ink-3);
    font-weight: 400;
  }
  .b-field :global(input:not([type="checkbox"]):not([type="radio"])),
  .b-field :global(select),
  .b-field :global(textarea) {
    height: var(--b-h);
    box-sizing: border-box;
    border-radius: var(--b-r-ctl);
    border: 1px solid var(--b-line);
    background: var(--b-card-2);
    color: var(--b-ink);
    padding: 0 var(--b-s4);
    font: var(--b-t-md) var(--b-font);
    font-size: 16px;
    width: 100%;
    outline: 0;
  }
  .b-field :global(textarea) {
    height: auto;
    min-height: var(--b-h);
    padding: var(--b-s3) var(--b-s4);
  }
  .b-field :global(input:not([type="checkbox"]):not([type="radio"]):focus),
  .b-field :global(select:focus),
  .b-field :global(textarea:focus) {
    border-color: var(--b-accent);
    box-shadow: 0 0 0 4px var(--b-accent-soft);
  }
  .b-field :global(input:not([type="checkbox"]):not([type="radio"]):focus-visible),
  .b-field :global(select:focus-visible),
  .b-field :global(textarea:focus-visible) {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .b-field :global(input:not([type="checkbox"]):not([type="radio"])[aria-invalid="true"]),
  .b-field :global(select[aria-invalid="true"]),
  .b-field :global(textarea[aria-invalid="true"]) {
    border-color: var(--b-err);
  }
  .b-field :global(::placeholder) {
    color: var(--b-ink-3);
  }
  .b-field :global(.mono) {
    font-family: var(--b-mono);
  }
  .b-hint {
    font-size: var(--b-t-xs);
    color: var(--b-ink-3);
  }
  .b-err {
    font-size: var(--b-t-sm);
    color: var(--b-err);
  }
  @media (max-width: 760px) {
    .b-field :global(input:not([type="checkbox"]):not([type="radio"])),
    .b-field :global(select) {
      height: 48px;
    }
  }
</style>
