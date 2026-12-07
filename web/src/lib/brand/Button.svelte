<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "#lib/components/Icon.svelte";

  const p: {
    variant?: "primary" | "ghost" | "danger" | "link";
    type?: "button" | "submit";
    busy?: boolean;
    disabled?: boolean;
    icon?: string;
    href?: string;
    onclick?: (e: MouseEvent) => void;
    children: Snippet;
  } = $props();

  const variant = $derived(p.variant ?? "primary");
  const inert = $derived(Boolean(p.disabled || p.busy));
  const cls = $derived(
    `${variant === "link" ? "b-link" : `b-btn ${variant}`}${p.busy ? " busy" : ""}`,
  );

  function onActivate(e: MouseEvent) {
    if (inert) {
      e.preventDefault();
      return;
    }
    p.onclick?.(e);
  }
</script>

{#snippet inner()}
  {#if p.busy}
    <Icon name="progress_activity" />
  {:else if p.icon}
    <Icon name={p.icon} />
  {/if}
  {@render p.children()}
{/snippet}

{#if p.href !== undefined}
  <!-- href is caller-supplied; callers resolve() as needed -->
  <!-- eslint-disable svelte/no-navigation-without-resolve -->
  <a
    class={cls}
    role={inert ? "link" : undefined}
    href={inert ? undefined : p.href}
    aria-disabled={inert ? "true" : undefined}
    aria-busy={p.busy ? "true" : undefined}
    tabindex={inert ? -1 : undefined}
    onclick={onActivate}
  >
    {@render inner()}
  </a>
  <!-- eslint-enable svelte/no-navigation-without-resolve -->
{:else}
  <button
    class={cls}
    type={p.type ?? "button"}
    disabled={inert}
    aria-busy={p.busy ? "true" : undefined}
    onclick={onActivate}
  >
    {@render inner()}
  </button>
{/if}

<style>
  .b-btn,
  .b-link {
    -webkit-tap-highlight-color: transparent;
    text-decoration: none;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--b-s2);
  }
  .b-btn {
    height: var(--b-h);
    padding: 0 var(--b-s5);
    border-radius: var(--b-r-ctl);
    border: 1px solid transparent;
    font: 600 var(--b-t-md) var(--b-font);
    width: 100%;
    box-sizing: border-box;
    transition:
      transform var(--dur-1) var(--ease-out),
      opacity var(--dur-2) var(--ease-out);
  }
  .b-btn :global(.ms) {
    font-size: 20px;
  }
  .b-btn:active:not(:disabled):not([aria-disabled="true"]) {
    transform: scale(0.97);
  }
  .primary {
    background: var(--b-accent);
    color: var(--b-on-accent);
    box-shadow: 0 8px 20px -10px var(--b-accent);
  }
  .primary:hover:not(:disabled):not([aria-disabled="true"]) {
    background: var(--b-accent-strong);
  }
  .ghost {
    background: transparent;
    color: var(--b-ink);
    border-color: var(--b-line);
  }
  .ghost:hover:not(:disabled):not([aria-disabled="true"]) {
    background: var(--b-card-2);
  }
  .danger {
    background: transparent;
    color: var(--b-err);
    border-color: color-mix(in srgb, var(--b-err) 50%, transparent);
  }
  .b-btn:disabled,
  .b-btn[aria-disabled="true"] {
    opacity: 0.4;
    cursor: not-allowed;
    box-shadow: none;
  }
  .b-link {
    min-height: 44px;
    background: none;
    border: 0;
    color: var(--b-ink-2);
    font: 500 var(--b-t-sm) var(--b-font);
    padding: var(--b-s2);
    border-radius: var(--b-s2);
    box-sizing: border-box;
  }
  .b-link:hover:not(:disabled):not([aria-disabled="true"]) {
    color: var(--b-ink);
  }
  .b-link:disabled,
  .b-link[aria-disabled="true"] {
    opacity: 0.4;
    cursor: not-allowed;
  }
  .b-btn:focus-visible,
  .b-link:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .busy :global(.ms:first-child) {
    animation: b-spin 900ms linear infinite;
  }
</style>
