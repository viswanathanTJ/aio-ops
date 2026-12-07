<script lang="ts">
  const p: { size?: 72 | 88; sparks?: boolean } = $props();

  const size = $derived(p.size ?? 88);
  const sparks = $derived(p.sparks ?? true);
  const ids = Array.from({ length: 12 }, (_, i) => i);

  let box = $state<HTMLElement>();

  $effect(() => {
    if (!box || !sparks) return;
    box.querySelectorAll<HTMLElement>(".b-spark i").forEach((el, i) => {
      const a = (i / ids.length) * Math.PI * 2;
      const r = 60 + (i % 2) * 8;
      el.style.setProperty("--x", `${Math.round(Math.cos(a) * r)}px`);
      el.style.setProperty("--y", `${Math.round(Math.sin(a) * r)}px`);
      el.style.setProperty("--dl", `${300 + i * 25}ms`);
    });
  });
</script>

<div class="b-check" class:s72={size === 72} bind:this={box}>
  <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5" /></svg>
  {#if sparks}
    <div class="b-spark" aria-hidden="true">
      {#each ids as n (n)}<i data-brand-dynamic></i>{/each}
    </div>
  {/if}
</div>

<style>
  .b-check {
    width: 88px;
    height: 88px;
    border-radius: 50%;
    margin: 0 auto;
    display: grid;
    place-items: center;
    background: color-mix(in srgb, var(--b-ok) 16%, transparent);
    animation:
      b-pop var(--dur-4) var(--b-ease-spring) backwards,
      b-ring calc(var(--dur-4) * 2) var(--ease-out) 0.2s backwards;
    position: relative;
  }
  .b-check.s72 {
    width: 72px;
    height: 72px;
  }
  .b-check svg {
    width: 44px;
    height: 44px;
    stroke: var(--b-ok);
    stroke-width: 3.2;
    fill: none;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .s72 svg {
    width: 36px;
    height: 36px;
  }
  .b-check path {
    stroke-dasharray: 40;
    stroke-dashoffset: 40;
    animation: b-draw var(--dur-4) var(--ease-out) 250ms forwards;
  }
  .b-spark {
    position: absolute;
    inset: 0;
    pointer-events: none;
  }
  .b-spark i {
    position: absolute;
    left: 50%;
    top: 50%;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--b-accent);
    opacity: 0;
    animation: b-spark calc(var(--dur-4) * 2) var(--ease-out);
    animation-delay: var(--dl, 0.3s);
  }
</style>
