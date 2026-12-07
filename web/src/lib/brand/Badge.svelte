<script lang="ts">
  import Icon from "#lib/components/Icon.svelte";

  const p: { kind?: "accent" | "ok" | "warn" | "err"; icon: string } = $props();
</script>

<div class="b-badge {p.kind ?? 'accent'}"><Icon name={p.icon} /></div>

<style>
  .b-badge {
    width: 72px;
    height: 72px;
    border-radius: 50%;
    background: var(--b-accent-soft);
    color: var(--b-accent);
    display: grid;
    place-items: center;
    margin: 0 auto;
  }
  .b-badge :global(.ms) {
    font-size: 36px;
  }
  .err {
    background: color-mix(in srgb, var(--b-err) 14%, transparent);
    color: var(--b-err);
  }
  .ok {
    background: color-mix(in srgb, var(--b-ok) 16%, transparent);
    color: var(--b-ok);
  }
  .warn {
    background: color-mix(in srgb, var(--b-warn) 16%, transparent);
    color: var(--b-warn);
  }
</style>
