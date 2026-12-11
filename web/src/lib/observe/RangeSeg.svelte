<script lang="ts">
  import { tick } from 'svelte';
  import { t } from '#lib/i18n/en.ts';
  import type { Range } from './api.ts';

  let { value = $bindable() }: { value: Range } = $props();

  const options: { value: Range; label: string }[] = [
    { value: '1h', label: t('observe.range.1h') },
    { value: '24h', label: t('observe.range.24h') },
    { value: '7d', label: t('observe.range.7d') },
    { value: '30d', label: t('observe.range.30d') }
  ];

  let group = $state<HTMLElement>();
  const stop = $derived(Math.max(0, options.findIndex((o) => o.value === value)));

  async function go(i: number) {
    const j = (i + options.length) % options.length;
    value = options[j].value;
    await tick();
    group?.querySelectorAll<HTMLElement>('[role="radio"]')[j]?.focus();
  }

  function onkeydown(e: KeyboardEvent, i: number) {
    const to: Record<string, number> = {
      ArrowRight: i + 1,
      ArrowDown: i + 1,
      ArrowLeft: i - 1,
      ArrowUp: i - 1,
      Home: 0,
      End: options.length - 1
    };
    if (e.key in to) {
      e.preventDefault();
      void go(to[e.key]);
    }
  }
</script>

<div class="seg" role="radiogroup" aria-label={t('observe.range.label')} bind:this={group}>
  {#each options as o, i (o.value)}
    <button
      type="button"
      role="radio"
      class:sel={o.value === value}
      aria-checked={o.value === value}
      tabindex={i === stop ? 0 : -1}
      onclick={() => (value = o.value)}
      onkeydown={(e) => onkeydown(e, i)}
    >
      {o.label}
    </button>
  {/each}
</div>

<style>
  .seg {
    display: inline-flex;
    padding: 2px;
    border-radius: var(--b-r-pill);
    background: var(--b-card-2);
  }
  button {
    min-width: 44px;
    min-height: 44px;
    padding: 0 var(--b-s3);
    border: 0;
    border-radius: var(--b-r-pill);
    background: transparent;
    color: var(--b-ink-2);
    font: 500 var(--b-t-sm) var(--b-font);
    cursor: pointer;
    transition: transform var(--dur-1) var(--ease-out);
  }
  button:active {
    transform: scale(0.96);
  }
  button.sel {
    background: var(--b-accent-soft);
    color: var(--b-ink);
  }
  button:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
</style>
