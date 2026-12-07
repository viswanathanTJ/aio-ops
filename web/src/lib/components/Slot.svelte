<script lang="ts">
  import type { Component } from 'svelte';
  import { entries as app } from '#lib/slots/app/index.ts';
  import { entries as container } from '#lib/slots/container/index.ts';
  import { entries as dashboard } from '#lib/slots/dashboard/index.ts';
  import { entries as dashboardTop } from '#lib/slots/dashboard-top/index.ts';
  import { entries as security } from '#lib/slots/security/index.ts';
  import { entries as services } from '#lib/slots/services/index.ts';
  import { collect, type SlotCtx, type SlotEntry } from '#lib/slots/types.ts';

  const registries = { dashboard, 'dashboard-top': dashboardTop, container, services, security, app };
  type Surface = keyof typeof registries;

  let { surface, ctx = {} }: { surface: Surface; ctx?: SlotCtx } = $props();

  const isVisible = (e: SlotEntry) => {
    try {
      return !e.visible || e.visible(ctx);
    } catch {
      return false;
    }
  };
  const visible = $derived(collect(registries[surface] as SlotEntry[]).filter(isVisible));
  const loads: Record<string, ReturnType<SlotEntry['load']>> = {};
  const load = (e: SlotEntry) => {
    if (!(e.id in loads)) {
      try {
        loads[e.id] = e.load();
      } catch (err) {
        loads[e.id] = Promise.reject(err);
      }
    }
    return loads[e.id];
  };
</script>

{#each visible as entry (entry.id)}
  <div data-slot={entry.id}>
    {#await load(entry) then mod}
      {@const Entry = mod.default as Component<{ ctx: SlotCtx }>}
      <Entry {ctx} />
    {:catch}
      <!-- a failed entry renders nothing; its siblings are unaffected -->
    {/await}
  </div>
{/each}
