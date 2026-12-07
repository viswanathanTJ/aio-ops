<script lang="ts">
  import Icon from "#lib/components/Icon.svelte";
  import { t } from "#lib/i18n/en.ts";
  import { toast } from "./toast.svelte.ts";

  const p: {
    label?: string;
    value: string;
    copiedMsg: string;
    mono?: boolean;
  } = $props();

  async function copy() {
    try {
      await navigator.clipboard.writeText(p.value);
    } catch {
      // Clipboard blocked or unavailable: say so, so the user knows to copy by hand.
      toast(t("access.brand.copyFailed"));
      return;
    }
    toast(p.copiedMsg);
  }
</script>

<div class="b-copy">
  <div class="body">
    {#if p.label}<span class="lbl">{p.label}</span>{/if}
    <span class="val" class:mono={p.mono}>{p.value}</span>
  </div>
  <button
    type="button"
    class="b-iconbtn"
    aria-label={p.label
      ? `${t("access.brand.copy")} ${p.label}`
      : t("access.brand.copy")}
    onclick={copy}
  >
    <Icon name="content_copy" />
  </button>
</div>

<style>
  .b-copy {
    display: flex;
    align-items: center;
    gap: var(--b-s3);
    background: var(--b-card-2);
    border-radius: var(--b-r-ctl);
    padding: var(--b-s2) var(--b-s2) var(--b-s2) var(--b-s4);
  }
  .body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .lbl {
    font-size: var(--b-t-xs);
    color: var(--b-ink-3);
  }
  .val {
    font-size: var(--b-t-sm);
    overflow-wrap: anywhere;
  }
  .val.mono {
    font-family: var(--b-mono);
  }
  .b-iconbtn {
    flex: none;
    width: 44px;
    height: 44px;
    border-radius: var(--b-r-pill);
    border: 0;
    background: transparent;
    color: var(--b-ink-2);
    display: grid;
    place-items: center;
    cursor: pointer;
    -webkit-tap-highlight-color: transparent;
    transition: transform var(--dur-1) var(--ease-out);
  }
  .b-iconbtn:hover {
    background: var(--b-card);
  }
  .b-iconbtn:active {
    transform: scale(0.92);
  }
  .b-iconbtn:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
</style>
