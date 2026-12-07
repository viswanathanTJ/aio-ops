<script lang="ts" generics="T extends string">
  import { tick } from "svelte";

  let {
    label,
    options,
    value = $bindable(),
  }: {
    label: string;
    options: { value: T; title: string; sub?: string }[];
    value: T;
  } = $props();

  let group = $state<HTMLElement>();

  const stop = $derived.by(() => {
    const i = options.findIndex((o) => o.value === value);
    return i < 0 ? 0 : i;
  });

  async function go(i: number) {
    const n = options.length;
    if (n === 0) return;
    const j = ((i % n) + n) % n;
    value = options[j].value;
    await tick();
    group?.querySelectorAll<HTMLElement>('[role="radio"]')[j]?.focus();
  }

  function onkeydown(e: KeyboardEvent, i: number) {
    switch (e.key) {
      case "ArrowRight":
      case "ArrowDown":
        e.preventDefault();
        void go(i + 1);
        break;
      case "ArrowLeft":
      case "ArrowUp":
        e.preventDefault();
        void go(i - 1);
        break;
      case "Home":
        e.preventDefault();
        void go(0);
        break;
      case "End":
        e.preventDefault();
        void go(options.length - 1);
        break;
      case " ":
      case "Enter":
        e.preventDefault();
        value = options[i].value;
        break;
    }
  }
</script>

<div class="b-opts" role="radiogroup" aria-label={label} bind:this={group}>
  {#each options as o, i (o.value)}
    <button
      type="button"
      role="radio"
      class="b-opt"
      class:sel={o.value === value}
      aria-checked={o.value === value}
      tabindex={i === stop ? 0 : -1}
      onclick={() => (value = o.value)}
      onkeydown={(e) => onkeydown(e, i)}
    >
      <b>{o.title}</b>
      {#if o.sub}<small>{o.sub}</small>{/if}
    </button>
  {/each}
</div>

<style>
  .b-opts {
    display: flex;
    gap: var(--b-s2);
  }
  .b-opt {
    flex: 1;
    border: 1px solid var(--b-line);
    border-radius: var(--b-r-ctl);
    padding: var(--b-s3) var(--b-s4);
    cursor: pointer;
    background: transparent;
    color: var(--b-ink);
    text-align: left;
    font: inherit;
    min-height: var(--b-h);
    -webkit-tap-highlight-color: transparent;
    transition:
      transform var(--dur-1) var(--ease-out),
      opacity var(--dur-1) var(--ease-out);
  }
  .b-opt:active {
    transform: scale(0.97);
  }
  .b-opt b {
    display: block;
    font-weight: 600;
    font-size: var(--b-t-sm);
  }
  .b-opt small {
    color: var(--b-ink-3);
    font-size: var(--b-t-xs);
  }
  .b-opt.sel {
    border-color: var(--b-accent);
    background: var(--b-accent-soft);
  }
  .b-opt:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
</style>
