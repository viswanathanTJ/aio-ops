<script lang="ts">
  import Steps from "./Steps.svelte";

  let { current, direction }: { current: string; direction: "forward" | "back" } = $props();
</script>

<Steps {current} {direction}>
  <section data-step="a">A</section>
  <section data-step="b">B</section>
</Steps>
