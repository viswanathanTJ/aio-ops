<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import type { Range, SeriesResponse } from '../api.ts';
  import AreaChart from '../charts/AreaChart.svelte';
  import type { Point } from '../charts/chart.ts';
  import RangeSeg from '../RangeSeg.svelte';

  // Titled "Resources", not "Host resources": only the M0 Host card heading on `/` may say "host".
  let {
    series,
    failed,
    range = $bindable()
  }: { series: SeriesResponse | null; failed: boolean; range: Range } = $props();

  const uid = $props.id();

  const points = (key: string): Point[] =>
    (series?.series.find((s) => s.key === key)?.points ?? []).map(
      (p): Point => [p[0] ?? 0, p[1] ?? null, p[2] ?? null]
    );

  const lines = $derived([
    { label: t('observe.chart.cpuPct'), tone: 'accent' as const, points: points('host.cpu.total') },
    { label: t('observe.chart.memPct'), tone: 'alt' as const, points: points('host.mem.used_pct') }
  ]);

  const caption = $derived(
    series
      ? series.resolution === 'raw'
        ? t('observe.res.raw')
        : series.resolution === '1m'
          ? t('observe.res.m1')
          : t('observe.res.h1')
      : ''
  );
</script>

<section class="card res" aria-labelledby="{uid}-title">
  <div class="card-head">
    <h2 id="{uid}-title">{t('observe.overview.resources')}</h2>
    <span class="grow"></span>
    <RangeSeg bind:value={range} />
  </div>
  {#if series}
    <AreaChart series={lines} unit="pct" height={220} />
    <div class="legend">
      <span class="key"><i class="swatch accent"></i>{t('observe.chart.cpuPct')}</span>
      <span class="key"><i class="swatch alt"></i>{t('observe.chart.memPct')}</span>
      <span class="muted res-note">{caption}</span>
    </div>
  {:else if failed}
    <p class="muted unavailable">{t('observe.overview.unavailable')}</p>
  {:else}
    <!-- Holds the chart's height while it loads, so the cards below do not jump. -->
    <div class="placeholder" aria-hidden="true"></div>
  {/if}
</section>

<style>
  .res {
    min-width: 0;
  }
  .card-head {
    flex-wrap: wrap;
  }
  .grow {
    flex: 1;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--b-s2) var(--b-s5);
    margin-top: var(--b-s2);
    font-size: var(--b-t-xs);
  }
  .key {
    display: inline-flex;
    align-items: center;
    gap: var(--b-s2);
  }
  .swatch {
    width: 8px;
    height: 8px;
    border-radius: 50%;
  }
  .swatch.accent {
    background: var(--b-accent);
  }
  .swatch.alt {
    background: var(--b-ink-2);
  }
  .res-note {
    margin-left: auto;
  }
  .unavailable {
    margin: 0;
  }
  .placeholder {
    height: 220px;
  }
</style>
