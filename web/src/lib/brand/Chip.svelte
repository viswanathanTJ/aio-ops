<script lang="ts">
  import type { Snippet } from "svelte";
  const p: { dot?: boolean; children: Snippet } = $props();
</script>

<span class="b-chip">
  {#if p.dot}<i></i>{/if}
  {@render p.children()}
</span>

<style>
  .b-chip {
    display: inline-flex;
    align-items: center;
    gap: var(--b-s2);
    padding: var(--b-s1) var(--b-s3);
    border-radius: var(--b-r-pill);
    background: var(--b-card-2);
    font: 500 var(--b-t-sm) var(--b-mono);
    color: var(--b-ink-2);
    align-self: center;
  }
  i {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--b-ok);
  }
</style>
