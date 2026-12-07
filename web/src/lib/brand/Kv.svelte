<script lang="ts">
  const p: { rows: [string, string, boolean?][] } = $props();
</script>

<dl class="b-kv">
  {#each p.rows as [k, v, mono], i (i)}
    <dt>{k}</dt>
    <dd class:mono>{v}</dd>
  {/each}
</dl>

<style>
  .b-kv {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--b-s2) var(--b-s4);
    font-size: var(--b-t-sm);
    background: var(--b-card-2);
    padding: var(--b-s4);
    border-radius: var(--b-r-ctl);
    margin: 0;
  }
  dt {
    color: var(--b-ink-3);
  }
  dd {
    margin: 0;
    text-align: right;
    overflow-wrap: anywhere;
  }
  dd.mono {
    font-family: var(--b-mono);
  }
</style>
