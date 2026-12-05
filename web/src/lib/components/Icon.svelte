<script lang="ts">
  let { name, fill = false }: { name: string; fill?: boolean } = $props();
</script>

<span class="ms" class:fill aria-hidden="true">{name}</span>
