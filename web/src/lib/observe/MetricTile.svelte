<script lang="ts">
  import { resolve } from '$app/paths';
  import type { RouteId } from '$app/types';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import Sparkline from './charts/Sparkline.svelte';

  // Icons are passed as `icon: '…'` literals listed in ./icons.ts so the font subset keeps them.
  const p: {
    icon: string;
    label: string;
    value: string;
    sub?: string;
    spark?: (number | null)[];
    href?: RouteId;
    /** A short warning shown in the tile (e.g. "Near full"); also tints the tile. */
    warn?: string;
  } = $props();
</script>

{#snippet body()}
  <div class="label"><Icon name={p.icon} /><span class="label-text">{p.label}</span></div>
  <div class="value">{p.value}</div>
  {#if p.sub}<div class="sub">{p.sub}</div>{/if}
  {#if p.warn}<div class="warn-note"><Icon name="warning" />{p.warn}</div>{/if}
  {#if p.spark && p.spark.length > 1}
    <div class="spark"><Sparkline values={p.spark} label={t('observe.chart.spark', { label: p.label })} /></div>
  {/if}
{/snippet}

{#if p.href}
  <a class="tile link" class:warn={!!p.warn} href={resolve(p.href)}>{@render body()}</a>
{:else}
  <div class="tile" class:warn={!!p.warn}>{@render body()}</div>
{/if}

<style>
  .tile {
    display: flex;
    flex-direction: column;
    gap: var(--b-s1);
    min-width: 0;
    padding: var(--b-s4) var(--b-s5);
    border-radius: var(--b-r-card);
    background: var(--b-card);
    border: 1px solid var(--b-line);
    color: var(--b-ink);
    text-decoration: none;
  }
  .tile.warn {
    border-color: var(--b-warn);
  }
  .warn-note {
    display: flex;
    align-items: center;
    gap: var(--b-s1);
    font-size: var(--b-t-xs);
    font-weight: 500;
    color: var(--b-warn);
  }
  .warn-note :global(.ms) {
    font-size: 16px;
  }
  .link:hover {
    border-color: var(--b-accent);
  }
  .link:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .label {
    display: flex;
    align-items: center;
    gap: var(--b-s2);
    font-size: var(--b-t-sm);
    color: var(--b-ink-2);
  }
  .label :global(.ms) {
    flex: none;
    font-size: 18px;
  }
  .label-text {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .value {
    font-size: var(--b-t-xl);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }
  .sub {
    font-size: var(--b-t-xs);
    color: var(--b-ink-2);
    overflow-wrap: anywhere;
  }
  .spark {
    margin-top: var(--b-s2);
  }
</style>
