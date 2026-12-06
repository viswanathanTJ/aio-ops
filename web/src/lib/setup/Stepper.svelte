<script lang="ts">
  import { t } from '#lib/i18n/en.ts';

  let { steps, current }: { steps: string[]; current: number } = $props();
</script>

<div class="stepper">
  <ol aria-label={t('setup.steps.label')}>
    {#each steps as label, i (label)}
      <li class:done={i <= current} aria-current={i === current ? 'step' : undefined}>
        <span class="sr-only">{label}</span>
      </li>
    {/each}
  </ol>
  <p class="muted">{t('setup.step.count', { n: current + 1, total: steps.length })}</p>
</div>

<style>
  ol {
    display: flex;
    gap: 6px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  li {
    flex: 1;
    height: 4px;
    border-radius: 2px;
    background: var(--outline-variant);
  }
  li.done {
    background: var(--primary);
  }
  p {
    margin: 8px 0 0;
    font-size: var(--fs-label);
  }
</style>
