<script lang="ts">
  import { hideToast, toasts } from "./toast.svelte.ts";

  const cur = $derived(toasts.current);

  function act() {
    cur?.action?.run();
    hideToast();
  }
</script>

<div class="b-toast" class:show={cur?.open} role="status" aria-live="polite">
  {#if cur}
    <span class="msg">{cur.msg}</span>
    {#if cur.action}
      <button type="button" class="act" onclick={act}>{cur.action.label}</button>
    {/if}
  {/if}
</div>

<style>
  .b-toast {
    position: fixed;
    left: 50%;
    bottom: max(24px, env(safe-area-inset-bottom));
    transform: translate(-50%, 16px);
    opacity: 0;
    pointer-events: none;
    display: flex;
    align-items: center;
    gap: var(--b-s3);
    max-width: calc(100vw - 32px);
    background: var(--b-ink);
    color: var(--b-bg);
    padding: var(--b-s3) var(--b-s5);
    border-radius: var(--b-r-pill);
    font: 500 var(--b-t-sm) var(--b-font);
    z-index: 99;
    transition:
      opacity var(--dur-2) var(--ease-out),
      transform var(--dur-2) var(--ease-out);
  }
  .b-toast:not(:has(*)) {
    padding: 0;
  }
  .b-toast.show {
    opacity: 1;
    transform: translate(-50%, 0);
    pointer-events: auto;
  }
  .act {
    min-height: 44px;
    padding: 0 var(--b-s3);
    border: 0;
    background: transparent;
    color: var(--b-bg);
    text-decoration: underline;
    font: 600 var(--b-t-sm) var(--b-font);
    cursor: pointer;
    border-radius: var(--b-r-pill);
  }
  .act:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
</style>
