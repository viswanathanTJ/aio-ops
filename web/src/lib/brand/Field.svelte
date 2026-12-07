<script lang="ts">
  import type { Snippet } from "svelte";

  const p: {
    id: string;
    label: string;
    optional?: boolean;
    hint?: string;
    error?: string;
    children: Snippet;
  } = $props();

  // A child snippet's input cannot receive attributes from here, so wire the
  // a11y attributes onto the element carrying `id` once it is mounted.
  $effect(() => {
    const el = document.getElementById(p.id);
    if (!el) return;
    const ids = [p.hint ? `${p.id}-hint` : "", p.error ? `${p.id}-err` : ""]
      .filter(Boolean)
      .join(" ");
    if (ids) el.setAttribute("aria-describedby", ids);
    else el.removeAttribute("aria-describedby");
    if (p.error) el.setAttribute("aria-invalid", "true");
    else el.removeAttribute("aria-invalid");
  });
</script>

<div class="b-field">
  <label for={p.id}>
    {p.label}{#if p.optional}&nbsp;<em>(optional)</em>{/if}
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
  .b-field :global(input),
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
  .b-field :global(input:focus),
  .b-field :global(select:focus),
  .b-field :global(textarea:focus) {
    border-color: var(--b-accent);
    box-shadow: 0 0 0 4px var(--b-accent-soft);
  }
  .b-field :global(input:focus-visible),
  .b-field :global(select:focus-visible),
  .b-field :global(textarea:focus-visible) {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .b-field :global(input[aria-invalid="true"]),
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
    .b-field :global(input),
    .b-field :global(select) {
      height: 48px;
    }
  }
</style>
