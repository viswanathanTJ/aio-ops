<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import { byUnit } from '../format.ts';
  import { areaPath, bandPath, chartWidth, DESKTOP_W, linePath, scaleMax, stats, type Point } from './chart.ts';

  type Series = { label: string; tone: 'accent' | 'alt'; points: Point[] };
  const p: { series: Series[]; unit: 'pct' | 'bytes' | 'bps'; height?: number; band?: boolean } = $props();

  const uid = $props.id();
  const h = $derived(p.height ?? 180);
  let box = $state<HTMLDivElement>();
  let w = $state(DESKTOP_W);

  // Below 560 px the viewBox takes the real width so the chart is not squashed; jsdom and old
  // browsers have no ResizeObserver and keep the desktop width.
  $effect(() => {
    if (!box || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      const last = entries[entries.length - 1];
      if (last) w = chartWidth(last.contentRect.width);
    });
    ro.observe(box);
    return () => ro.disconnect();
  });

  const max = $derived(scaleMax(p.series.map((s) => s.points), p.unit));
  const grid = $derived([0, 1, 2, 3].map((g) => 4 + ((h - 4) * g) / 3));

  const summary = $derived(
    p.series
      .map((s) => {
        const st = stats(s.points);
        if (!st) return t('observe.chart.noData', { label: s.label });
        return t('observe.chart.summary', {
          label: s.label,
          min: byUnit(st.min, p.unit),
          avg: byUnit(st.avg, p.unit),
          max: byUnit(st.max, p.unit)
        });
      })
      .join('; ')
  );
</script>

<div class="area-chart" bind:this={box}>
  <svg
    role="img"
    aria-label={summary}
    viewBox="0 0 {w} {h}"
    width="100%"
    height={h}
    preserveAspectRatio="none"
  >
    <title>{summary}</title>
    <defs>
      {#each p.series as s, i (s.label)}
        <linearGradient id="{uid}-g{i}" x1="0" x2="0" y1="0" y2="1">
          <stop class="stop {s.tone}" offset="0" stop-opacity="0.35" />
          <stop class="stop {s.tone}" offset="1" stop-opacity="0" />
        </linearGradient>
      {/each}
    </defs>
    {#each grid as gy (gy)}
      <line class="grid" x1="0" x2={w} y1={gy} y2={gy} vector-effect="non-scaling-stroke" />
    {/each}
    {#each p.series as s, i (s.label)}
      <g class="series">
        {#if p.band}
          <path class="band {s.tone}" d={bandPath(s.points, w, h, max)} />
        {/if}
        <path class="area" d={areaPath(s.points, w, h, max)} fill="url(#{uid}-g{i})" />
        <path class="line {s.tone}" d={linePath(s.points, w, h, max)} vector-effect="non-scaling-stroke" />
      </g>
    {/each}
  </svg>
</div>

<style>
  .area-chart {
    min-width: 0;
  }
  svg {
    display: block;
    overflow: visible;
  }
  .grid {
    stroke: var(--b-line);
    stroke-width: 1;
    stroke-dasharray: 3 4;
  }
  .line {
    fill: none;
    stroke-width: 2;
    stroke-linejoin: round;
    stroke-linecap: round;
  }
  .line.accent {
    stroke: var(--b-accent);
  }
  .line.alt {
    stroke: var(--b-ink-2);
  }
  .stop.accent {
    stop-color: var(--b-accent);
  }
  .stop.alt {
    stop-color: var(--b-ink-2);
  }
  .band {
    stroke: none;
    opacity: 0.16;
  }
  .band.accent {
    fill: var(--b-accent);
  }
  .band.alt {
    fill: var(--b-ink-2);
  }
  /* Draw-in is an opacity fade only; the global reduced-motion block collapses it. */
  .series {
    animation: obs-chart-in var(--dur-4) var(--ease-out) backwards;
  }
  @keyframes obs-chart-in {
    from {
      opacity: 0;
    }
  }
</style>
