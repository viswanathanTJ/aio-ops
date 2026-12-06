<script lang="ts">
  import type { SlotCtx } from "./types.ts";
  let { ctx = {} }: { ctx?: SlotCtx } = $props();
</script>

<span data-testid="probe" data-keys={Object.keys(ctx).join()}>probe</span>
