<script lang="ts">
  const p: { value: number; max: number; label: string } = $props();

  let bar = $state<HTMLElement>();
  const ratio = $derived(
    p.max > 0 ? Math.min(1, Math.max(0, p.value / p.max)) : 0,
  );

  $effect(() => {
    bar?.style.setProperty("--p", String(ratio));
  });
</script>

<div class="b-prog">
  <div
    class="b-bar"
    role="progressbar"
    aria-label={p.label}
    aria-valuemin={0}
    aria-valuemax={p.max}
    aria-valuenow={p.value}
    data-brand-dynamic
    bind:this={bar}
  >
    <i></i>
  </div>
  <span>{p.label}</span>
</div>

<style>
  .b-prog {
    display: flex;
    align-items: center;
    gap: var(--b-s3);
    font-size: var(--b-t-sm);
    color: var(--b-ink-3);
  }
  .b-bar {
    flex: 1;
    height: 4px;
    border-radius: var(--b-r-pill);
    background: var(--b-line);
    overflow: hidden;
  }
  .b-bar i {
    display: block;
    height: 100%;
    width: 100%;
    border-radius: inherit;
    background: var(--b-accent);
    transform: scaleX(var(--p, 0));
    transform-origin: left;
    transition: transform var(--dur-4) var(--ease-out);
  }
</style>
