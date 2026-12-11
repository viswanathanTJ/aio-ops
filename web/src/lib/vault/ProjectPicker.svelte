<script lang="ts">
  import { Field } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { VaultProjectSummary } from './api.ts';

  let { projects, value = $bindable() }: { projects: VaultProjectSummary[]; value: string } = $props();
  const id = $props.id();
</script>

<Field id="{id}-project" label={t('vault.bar.project')}>
  <select id="{id}-project" bind:value>
    {#each projects as pr (pr.slug)}
      <option value={pr.slug}>{pr.name}</option>
    {/each}
  </select>
</Field>
