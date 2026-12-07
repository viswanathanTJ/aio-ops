<script lang="ts">
  import type { Snippet } from "svelte";
  const p: { children: Snippet } = $props();
</script>

<div class="b-pair">{@render p.children()}</div>

<style>
  .b-pair {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--b-s3);
  }
</style>
