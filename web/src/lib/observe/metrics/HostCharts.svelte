<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import type { SeriesResponse } from '../api.ts';
  import AreaChart from '../charts/AreaChart.svelte';
  import { bytes, pct, rate } from '../format.ts';
  import { cpuStats, lastOf, pointsOf, sumOf } from './series.ts';

  /** `failed` marks the CPU and memory cards; `netFailed` and `ioFailed` (default: same as `failed`) the network and disk I/O cards. */
  const p: { series: SeriesResponse | null; failed: boolean; netFailed?: boolean; ioFailed?: boolean } = $props();
  const uid = $props.id();

  const cpu = $derived(pointsOf(p.series, 'host.cpu.total'));
  const used = $derived(pointsOf(p.series, 'host.mem.used'));
  const cache = $derived(pointsOf(p.series, 'host.mem.cache'));
  const netIn = $derived(sumOf(p.series, (k) => k.startsWith('host.net.') && k.endsWith('.rx_bps')));
  const netOut = $derived(sumOf(p.series, (k) => k.startsWith('host.net.') && k.endsWith('.tx_bps')));
  const read = $derived(sumOf(p.series, (k) => k.startsWith('host.diskio.') && k.endsWith('.read_bps')));
  const write = $derived(sumOf(p.series, (k) => k.startsWith('host.diskio.') && k.endsWith('.write_bps')));

  const cardFailed = (id: string): boolean =>
    id === 'net' ? (p.netFailed ?? p.failed) : id === 'io' ? (p.ioFailed ?? p.failed) : p.failed;
  const has = (id: string): boolean => p.series !== null && !cardFailed(id);

  const dash = '—';
  const cpuCaption = $derived.by(() => {
    const s = cpuStats(cpu);
    return s ? t('observe.metrics.cpuCaption', { avg: pct(s.avg), p95: pct(s.p95), max: pct(s.max) }) : dash;
  });
  const memCaption = $derived.by(() => {
    const u = lastOf(used);
    const c = lastOf(cache);
    return u === null ? dash : t('observe.metrics.memCaption', { used: bytes(u), cache: c === null ? dash : bytes(c) });
  });
  const ioCaption = $derived.by(() => {
    const r = lastOf(read);
    const w = lastOf(write);
    return r === null && w === null
      ? dash
      : t('observe.metrics.ioCaption', { read: r === null ? dash : rate(r), write: w === null ? dash : rate(w) });
  });
</script>

{#snippet card(id: string, title: string, caption: string | null)}
  <section class="card" aria-labelledby="{uid}-{id}">
    <div class="card-head">
      <h2 id="{uid}-{id}">{title}</h2>
      {#if caption}<span class="muted caption">{caption}</span>{/if}
    </div>
    {#if id === 'cpu' && has(id)}
      <AreaChart series={[{ label: t('observe.chart.cpuPct'), tone: 'accent', points: cpu }]} unit="pct" band />
    {:else if id === 'mem' && has(id)}
      <AreaChart
        series={[
          { label: t('observe.chart.used'), tone: 'accent', points: used },
          { label: t('observe.chart.cache'), tone: 'alt', points: cache }
        ]}
        unit="bytes"
      />
      {@render legend(t('observe.chart.used'), t('observe.chart.cache'))}
    {:else if id === 'net' && has(id)}
      <AreaChart
        series={[
          { label: t('observe.chart.in'), tone: 'accent', points: netIn },
          { label: t('observe.chart.out'), tone: 'alt', points: netOut }
        ]}
        unit="bps"
      />
      {@render legend(t('observe.chart.in'), t('observe.chart.out'))}
    {:else if id === 'io' && has(id)}
      <AreaChart
        series={[
          { label: t('observe.chart.read'), tone: 'accent', points: read },
          { label: t('observe.chart.write'), tone: 'alt', points: write }
        ]}
        unit="bps"
      />
      {@render legend(t('observe.chart.read'), t('observe.chart.write'))}
    {:else if cardFailed(id)}
      <p class="muted unavailable">{t('observe.metrics.unavailable')}</p>
    {:else}
      <!-- Holds the chart's height while it loads, so the cards below do not jump. -->
      <div class="placeholder" aria-hidden="true"></div>
    {/if}
  </section>
{/snippet}

{#snippet legend(a: string, b: string)}
  <div class="legend">
    <span class="key"><i class="swatch accent"></i>{a}</span>
    <span class="key"><i class="swatch alt"></i>{b}</span>
  </div>
{/snippet}

<div class="grid">
  {@render card('cpu', t('observe.metrics.cpu'), has('cpu') ? cpuCaption : null)}
  {@render card('mem', t('observe.metrics.memory'), has('mem') ? memCaption : null)}
  {@render card('net', t('observe.metrics.network'), null)}
  {@render card('io', t('observe.metrics.diskio'), has('io') ? ioCaption : null)}
</div>

<style>
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr));
    gap: var(--b-s4);
  }
  .card {
    min-width: 0;
  }
  .card-head {
    flex-wrap: wrap;
    justify-content: space-between;
  }
  .caption {
    font-size: var(--b-t-xs);
    overflow-wrap: anywhere;
  }
  .legend {
    display: flex;
    gap: var(--b-s5);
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
  .unavailable {
    margin: 0;
  }
  .placeholder {
    height: 180px;
  }
</style>
