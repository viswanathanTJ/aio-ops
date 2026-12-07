<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "#lib/components/Icon.svelte";

  const p: {
    kind: "info" | "ok" | "bad" | "warn" | "run";
    icon?: string;
    children: Snippet;
  } = $props();

  // Literal `icon:` values keep the per-kind defaults in the icon subset.
  const defaults = {
    info: { icon: 'info' },
    ok: { icon: 'check_circle' },
    bad: { icon: 'error' },
    warn: { icon: 'warning' },
    run: { icon: 'progress_activity' },
  } as const;
  const chosen = $derived({ icon: p.icon ?? defaults[p.kind].icon });
</script>

<div class="b-note {p.kind}" role={p.kind === "bad" ? "alert" : "status"}>
  <Icon name={chosen.icon} />
  <div>{@render p.children()}</div>
</div>

<style>
  .b-note {
    display: flex;
    gap: var(--b-s3);
    align-items: flex-start;
    padding: var(--b-s3) var(--b-s4);
    border-radius: var(--b-r-ctl);
    background: var(--b-card-2);
    font-size: var(--b-t-sm);
    color: var(--b-ink-2);
    animation: b-in var(--dur-2) var(--ease-out);
  }
  .b-note :global(.ms) {
    font-size: 20px;
    flex: none;
    margin-top: 1px;
  }
  .b-note :global(b) {
    color: var(--b-ink);
    font-weight: 600;
  }
  .ok {
    background: color-mix(in srgb, var(--b-ok) 12%, transparent);
  }
  .ok :global(.ms) {
    color: var(--b-ok);
  }
  .bad {
    background: color-mix(in srgb, var(--b-err) 12%, transparent);
  }
  .bad :global(.ms) {
    color: var(--b-err);
  }
  .warn {
    background: color-mix(in srgb, var(--b-warn) 14%, transparent);
  }
  .warn :global(.ms) {
    color: var(--b-warn);
  }
  .run :global(.ms) {
    animation: b-spin 900ms linear infinite;
    color: var(--b-accent);
  }
</style>
