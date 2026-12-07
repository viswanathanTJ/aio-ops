<script lang="ts">
  const p: { codes: string[] } = $props();

  let grid = $state<HTMLElement>();

  $effect(() => {
    void p.codes;
    grid?.querySelectorAll<HTMLElement>("span").forEach((el, i) => {
      el.style.setProperty("--i", String(i));
    });
  });
</script>

<div class="b-codes" bind:this={grid}>
  {#each p.codes as c, i (i)}<span data-brand-dynamic>{c}</span>{/each}
</div>

<style>
  .b-codes {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--b-s2);
  }
  .b-codes span {
    font: 500 var(--b-t-sm) var(--b-mono);
    padding: var(--b-s3);
    border-radius: var(--b-s3);
    background: var(--b-card-2);
    text-align: center;
    letter-spacing: 0.04em;
    animation: b-in var(--dur-2) var(--ease-out) backwards;
    animation-delay: calc(var(--i, 0) * 30ms);
  }
  @media (max-width: 480px) {
    .b-codes span {
      padding: var(--b-s2);
    }
  }
</style>
