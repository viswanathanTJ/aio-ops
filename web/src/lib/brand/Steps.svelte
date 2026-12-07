<!--
  Steps contract: children render several direct child elements, each carrying
  `data-step="<id>"`. Steps shows only the one whose id equals `current`: the
  others get the `hidden` attribute (set from an effect, since children are a
  single snippet). The current one gets class `b-step-on` (plus `b-step-back`
  when direction is 'back') and its enter animation is re-triggered on every
  change of `current`. Only direct children of the wrapper are managed.
-->
<script lang="ts">
  import type { Snippet } from "svelte";

  const p: {
    current: string;
    direction?: "forward" | "back";
    children: Snippet;
  } = $props();

  let root = $state<HTMLElement>();
  let last: string | undefined;

  $effect(() => {
    const current = p.current;
    const back = p.direction === "back";
    if (!root) return;
    const changed = last !== current;
    last = current;
    for (const el of root.querySelectorAll<HTMLElement>(":scope > [data-step]")) {
      const on = el.dataset.step === current;
      el.hidden = !on;
      if (!on) {
        el.classList.remove("b-step-on", "b-step-back");
        continue;
      }
      el.classList.toggle("b-step-back", back);
      if (changed || !el.classList.contains("b-step-on")) {
        el.classList.remove("b-step-on");
        void el.offsetWidth;
        el.classList.add("b-step-on");
      }
    }
  });
</script>

<div class="b-steps" bind:this={root}>
  {@render p.children()}
</div>

<style>
  .b-steps > :global([data-step]) {
    display: flex;
    flex-direction: column;
    gap: var(--b-s5);
  }
  .b-steps > :global([data-step][hidden]) {
    display: none;
  }
  .b-steps > :global(.b-step-on) {
    animation: b-in var(--dur-2) var(--ease-out) backwards;
  }
  .b-steps > :global(.b-step-on.b-step-back) {
    animation-name: b-in-back;
  }
</style>
