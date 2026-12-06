<script lang="ts">
  import type { Component } from 'svelte';
  import { entries as app } from '#lib/slots/app/index.ts';
  import { entries as container } from '#lib/slots/container/index.ts';
  import { entries as dashboard } from '#lib/slots/dashboard/index.ts';
  import { entries as security } from '#lib/slots/security/index.ts';
  import { entries as services } from '#lib/slots/services/index.ts';
  import { collect, type SlotCtx, type SlotEntry } from '#lib/slots/types.ts';

  type Surface = 'dashboard' | 'container' | 'services' | 'security' | 'app';
  const registries: Record<Surface, SlotEntry[]> = { dashboard, container, services, security, app };

  let { surface, ctx = {} }: { surface: Surface; ctx?: SlotCtx } = $props();

  const visible = $derived(collect(registries[surface]).filter((e) => !e.visible || e.visible(ctx)));
  const loads: Record<string, ReturnType<SlotEntry['load']>> = {};
  const load = (e: SlotEntry) => {
    return (loads[e.id] ??= e.load());
  };
</script>

{#each visible as entry (entry.id)}
  <div data-slot={entry.id}>
    {#await load(entry) then mod}
      {@const Entry = mod.default as Component<{ ctx: SlotCtx }>}
      <Entry {ctx} />
    {/await}
  </div>
{/each}
