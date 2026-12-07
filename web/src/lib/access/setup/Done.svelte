<script lang="ts">
  import { Button, SuccessCheck } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';

  /** `ip` is the address `finish` saved for the IP layer; null when nothing was saved. */
  const p: { shown: boolean; ip: string | null; href: string } = $props();

  const [before, after] = t('access.setup.done.ip').split('{ip}');
</script>

<!-- Mounted only once Done shows, so the check and sparks play when it appears. -->
{#if p.shown}<SuccessCheck sparks />{/if}
<StepHead title={t('access.setup.done.title')} sub={t('access.setup.done.sub')} />
<Button href={p.href}>{t('access.setup.done.cta')}<Icon name="arrow_forward" /></Button>
{#if p.ip}
  <p class="foot">{before}<span class="mono">{p.ip}</span>{after}</p>
{/if}

<style>
  .foot {
    margin: 0;
    text-align: center;
    font-size: var(--b-t-xs);
    color: var(--b-ink-3);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--b-mono);
  }
</style>
