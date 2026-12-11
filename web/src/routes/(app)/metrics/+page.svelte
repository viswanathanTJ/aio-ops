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
  // 16 series; then the page splits them into three requests (and keeps doing so). The network and
  // disk I/O groups are on their own because interfaces (podman0, wg0, tailscale0, ...) or disks can
  // alone exceed the limit, and one group failing must not take the other charts down.
  const MAIN_KEYS = ['host.cpu.total', 'host.mem.used', 'host.mem.cache'];
  const NET_KEYS = ['host.net.'];
  const IO_KEYS = ['host.diskio.'];
  const CHART_KEYS = [...MAIN_KEYS, ...NET_KEYS, ...IO_KEYS];
  let split = false;

  const inGroup = (keys: string[]) => (k: string) => keys.some((p) => k === p || (p.endsWith('.') && k.startsWith(p)));
  const inMain = inGroup(MAIN_KEYS);
  const inNet = inGroup(NET_KEYS);
  const inIo = inGroup(IO_KEYS);

  interface Fetched {
    res: SeriesResponse | null;
    mainOk: boolean;
    netOk: boolean;
    ioOk: boolean;
  }

  async function fetchSeries(r: Range, background: boolean): Promise<Fetched> {
    const o = background ? { background: true } : undefined;
    if (!split) {
      try {
        return { res: await getSeries(CHART_KEYS, r, o), mainOk: true, netOk: true, ioOk: true };
      } catch (e) {
        if (!(e instanceof ApiFailure && e.status === 400 && e.code === 'validation')) {
          return { res: null, mainOk: false, netOk: false, ioOk: false };
        }
        split = true;
      }
    }
    const [a, b, c] = await Promise.allSettled([
      getSeries(MAIN_KEYS, r, o),
      getSeries(NET_KEYS, r, o),
      getSeries(IO_KEYS, r, o)
    ]);
    const ok = [a, b, c].flatMap((x) => (x.status === 'fulfilled' ? [x.value] : []));
    const res = ok.length ? { ...ok[0], series: ok.flatMap((x) => x.series) } : null;
    return {
      res,
      mainOk: a.status === 'fulfilled',
      netOk: b.status === 'fulfilled',
      ioOk: c.status === 'fulfilled'
    };
  }

  let range = $state<Range>('24h'); // the default range; `requested` below starts equal
  let series = $state<SeriesResponse | null>(null);
  /** The range `series` was loaded for. */
  let seriesRange: Range | null = null;
  let seriesFailed = $state(false);
  let netFailed = $state(false);
  let ioFailed = $state(false);
  /** The range a series request is pending for (the `$effect` load or a tick). */
  let inflight: Range | null = null;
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
    inflight = r;
    try {
      const f = await fetchSeries(r, background);
      if (r !== range) return; // the range changed while this was in flight
      // A group that failed keeps its earlier points for this same range, if any; otherwise it is unavailable.
      const prev = seriesRange === r ? series : null;
      const keep = (ok: boolean, match: (k: string) => boolean) =>
        ok ? [] : (prev?.series.filter((x) => match(x.key)) ?? []);
      const kept = [...keep(f.mainOk, inMain), ...keep(f.netOk, inNet), ...keep(f.ioOk, inIo)];
      const base = f.res ?? prev;
      series = base ? { ...base, series: [...(f.res?.series ?? []), ...kept] } : null;
      if (series) seriesRange = r;
      seriesFailed = !f.mainOk && kept.every((x) => !inMain(x.key));
      netFailed = !f.netOk && kept.every((x) => !inNet(x.key));
      ioFailed = !f.ioOk && kept.every((x) => !inIo(x.key));
    } finally {
      if (inflight === r) inflight = null;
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
      (LIVE_MAX_RANGE.includes(r) || seriesRange !== r) && inflight !== r ? loadSeries(r, true) : null,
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

{#if live && range === '1h'}<LivePaused {live} />{/if}

<HostCharts {series} failed={seriesFailed} {netFailed} {ioFailed} />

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
