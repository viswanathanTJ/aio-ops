<script lang="ts">
  import { ApiFailure } from '#lib/api/client.ts';
  import { session } from '#lib/auth/session.svelte.ts';
  import { Chip } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import {
    getDisks,
    getSeries,
    getTop,
    type DiskView,
    type Range,
    type SeriesResponse,
    type TopItem
  } from '#lib/observe/api.ts';
  import { createLive, type Live } from '#lib/observe/live.svelte.ts';
  import LivePaused from '#lib/observe/LivePaused.svelte';
  import DiskUsage from '#lib/observe/metrics/DiskUsage.svelte';
  import HostCharts from '#lib/observe/metrics/HostCharts.svelte';
  import Retention from '#lib/observe/metrics/Retention.svelte';
  import { resolutionKey } from '#lib/observe/metrics/series.ts';
  import TopConsumers from '#lib/observe/metrics/TopConsumers.svelte';
  import { overviewTiming } from '#lib/observe/overview/timing.ts';
  import RangeSeg from '#lib/observe/RangeSeg.svelte';
  import { onMount } from 'svelte';

  const isOwner = $derived(session.value?.user.role === 'owner');

  // One request for every host chart. The server answers 400 when the keys resolve to more than
  // 16 series; then the page splits them into two requests (and keeps doing so).
  const CHART_KEYS = ['host.cpu.total', 'host.mem.used', 'host.mem.cache', 'host.net.', 'host.diskio.'];
  const MAIN_KEYS = CHART_KEYS.slice(0, 4);
  const IO_KEYS = ['host.diskio.'];
  let split = false;

  async function fetchSeries(r: Range, background: boolean): Promise<SeriesResponse> {
    const o = background ? { background: true } : undefined;
    if (!split) {
      try {
        return await getSeries(CHART_KEYS, r, o);
      } catch (e) {
        if (!(e instanceof ApiFailure && e.status === 400 && e.code === 'validation')) throw e;
        split = true;
      }
    }
    const [a, b] = await Promise.all([getSeries(MAIN_KEYS, r, o), getSeries(IO_KEYS, r, o)]);
    return { ...a, series: [...a.series, ...b.series] };
  }

  let range = $state<Range>('24h'); // the default range; `requested` below starts equal
  let series = $state<SeriesResponse | null>(null);
  /** The range `series` was loaded for. */
  let seriesRange: Range | null = null;
  let seriesFailed = $state(false);
  let disks = $state<DiskView[] | null>(null);
  let disksFailed = $state(false);
  let disksDone = false;
  let top = $state<TopItem[]>([]);
  let by = $state<'cpu' | 'mem' | 'net'>('cpu');
  /** The card shows once any list had rows, and then stays so the sort buttons stay reachable. */
  let topSeen = $state(false);
  let topDone = false;
  let live = $state<Live | null>(null);

  async function loadSeries(r: Range, background: boolean): Promise<void> {
    try {
      const res = await fetchSeries(r, background);
      if (r !== range) return; // the range changed while this was in flight
      series = res;
      seriesRange = r;
      seriesFailed = false;
    } catch {
      if (r !== range) return;
      seriesFailed = true;
      // Never leave another range's data under the selected range.
      if (seriesRange !== r) series = null;
    }
  }

  async function loadDisks(): Promise<void> {
    disksDone = true;
    try {
      disks = await getDisks({ background: true });
    } catch {
      disksFailed = true;
    }
  }

  async function loadTop(b: typeof by, background: boolean): Promise<void> {
    topDone = true;
    try {
      const res = await getTop(b, background ? { background: true } : undefined);
      if (b !== by) return;
      top = res.items;
      if (res.items.length > 0) topSeen = true;
    } catch {
      // The card stays as it is (hidden when it never had rows).
    }
  }

  // Ranges up to 6 h refresh every 10 s; longer ranges (and the disk and top lists) load once and
  // then only when the user changes something.
  const LIVE_MAX_RANGE: Range[] = ['1h'];

  async function tick(): Promise<void> {
    const r = range;
    await Promise.all([
      LIVE_MAX_RANGE.includes(r) || seriesRange !== r ? loadSeries(r, true) : null,
      disksDone ? null : loadDisks(),
      topDone ? null : loadTop(by, true)
    ]);
  }

  onMount(() => {
    let l: Live | undefined;
    const start = setTimeout(() => {
      l = createLive(tick);
      live = l;
    }, overviewTiming.firstTickMs);
    return () => {
      clearTimeout(start);
      l?.stop();
    };
  });

  // The first tick loads the first range; only a later change by the user requests here.
  let requested: Range = '24h';
  $effect(() => {
    const r = range;
    if (r === requested) return;
    requested = r;
    void loadSeries(r, false);
  });

  let requestedBy: typeof by = 'cpu';
  $effect(() => {
    const b = by;
    if (b === requestedBy) return;
    requestedBy = b;
    void loadTop(b, false);
  });

  const resolution = $derived(series ? t(resolutionKey(series.resolution)) : '');
</script>

<div class="bar">
  <div class="chips" role="group" aria-label={t('observe.metrics.targetLabel')}>
    <Chip><Icon name="dns" />{t('observe.metrics.target')}</Chip>
  </div>
  <RangeSeg bind:value={range} />
  {#if resolution}
    <span class="muted res">
      <span>{resolution}</span>{#if range === '1h'}<span> · {t('observe.live.autoRefresh')}</span>{/if}
    </span>
  {/if}
</div>

{#if live}<LivePaused {live} />{/if}

<HostCharts {series} failed={seriesFailed} />

<DiskUsage {disks} failed={disksFailed} />

{#if topSeen}<TopConsumers items={top} bind:by />{/if}

{#if isOwner}<Retention />{/if}

<style>
  .bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--b-s3) var(--b-s4);
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--b-s2);
  }
  .res {
    font-size: var(--b-t-xs);
  }
</style>
