<script lang="ts">
  import { getHost, type HostInfo } from '#lib/api/client.ts';
  import { session } from '#lib/auth/session.svelte.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Slot from '#lib/components/Slot.svelte';
  import { formatUptime } from '#lib/format.ts';
  import { health, loadHealth } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import { getSeries, getSummary, type MetricsSummary, type Range, type SeriesResponse } from '#lib/observe/api.ts';
  import { createLive, type Live } from '#lib/observe/live.svelte.ts';
  import LivePaused from '#lib/observe/LivePaused.svelte';
  import Greeting from '#lib/observe/overview/Greeting.svelte';
  import HostResources from '#lib/observe/overview/HostResources.svelte';
  import RecentActivity from '#lib/observe/overview/RecentActivity.svelte';
  import Tiles from '#lib/observe/overview/Tiles.svelte';
  import { overviewTiming } from '#lib/observe/overview/timing.ts';
  import { onMount } from 'svelte';

  let host = $state<HostInfo | null>(null);
  let hostFailed = $state(false);

  const agent = $derived(health.value?.agent);
  const role = $derived(session.value?.user.role);

  onMount(loadHealth);

  $effect(() => {
    if (agent !== 'up') {
      host = null;
      hostFailed = false;
      return;
    }
    let cancelled = false;
    getHost()
      .then((info) => {
        if (cancelled) return;
        host = info;
        hostFailed = info === null;
      })
      .catch(() => {
        if (!cancelled) hostFailed = true;
      });
    return () => {
      cancelled = true;
    };
  });

  // The M0 banner chain's final `{:else if host}` branch, as one predicate: the Host card shows
  // exactly when no banner does and the host facts have loaded. It renders lower on the page.
  const showHost = $derived(!health.unreachable && health.value !== null && agent === 'up' && !hostFailed);

  // Observe data. Each call is wrapped on its own: a failure keeps the last good value and shows a
  // muted "Unavailable" only when there is nothing to show (never role="alert" on this page).
  const RES_KEYS = ['host.cpu.total', 'host.mem.used_pct'];
  const SPARK_KEYS = ['host.cpu.total', 'host.net.'];

  let summary = $state<MetricsSummary | null>(null);
  let summaryFailed = $state(false);
  let resources = $state<SeriesResponse | null>(null);
  /** The range `resources` was loaded for. */
  let resourcesRange: Range | null = null;
  let resourcesFailed = $state(false);
  let sparks = $state<SeriesResponse | null>(null);
  let range = $state<Range>('24h'); // the default range; `requested` below starts equal
  let live = $state<Live | null>(null);

  async function loadSummary(): Promise<void> {
    try {
      summary = await getSummary({ background: true });
      summaryFailed = false;
    } catch {
      summaryFailed = true;
    }
  }

  /** The sparklines show the last hour. */
  const SPARK_WINDOW_S = 3600;
  /**
   * At 1h and 24h the sparkline keys ride along in the Resources request and the last hour is cut
   * from it, so a page load costs one series request, not two (the server's per-IP request budget
   * is shared by every asset and API call of a page load).
   */
  const sharesSparks = (r: Range) => r === '1h' || r === '24h';

  function lastHour(res: SeriesResponse): SeriesResponse {
    const n = Math.max(2, Math.ceil(SPARK_WINDOW_S / Math.max(1, res.step_s)));
    return { ...res, series: res.series.map((s) => ({ ...s, points: s.points.slice(-n) })) };
  }

  async function loadSparks(): Promise<void> {
    try {
      sparks = await getSeries(SPARK_KEYS, '1h', { background: true });
    } catch {
      // The tiles render without sparklines.
    }
  }

  /** `background` from the poll; a range change by the user is a foreground request. */
  async function loadResources(r: Range, background: boolean): Promise<void> {
    const withSparks = sharesSparks(r);
    try {
      const keys = withSparks ? [...RES_KEYS, 'host.net.'] : RES_KEYS;
      const res = await getSeries(keys, r, background ? { background: true } : undefined);
      if (withSparks) sparks = lastHour(res);
      if (r !== range) return; // the range changed while this was in flight
      resources = res;
      resourcesRange = r;
      resourcesFailed = false;
    } catch {
      if (r !== range) return;
      resourcesFailed = true;
      // Never leave another range's data under the selected range.
      if (resourcesRange !== r) resources = null;
    }
  }

  async function tick(): Promise<void> {
    const r = range;
    await Promise.all([loadSummary(), loadResources(r, true), sharesSparks(r) ? null : loadSparks()]);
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

  // The poll loads the first range; only a later change by the user requests here.
  let requested: Range = '24h';
  $effect(() => {
    const r = range;
    if (r === requested) return;
    requested = r;
    void loadResources(r, false);
  });

  /** Per-index sum of the avg column of every matching series; null where none has a value. */
  function valuesOf(s: SeriesResponse | null, match: (key: string) => boolean): (number | null)[] {
    const hits = s?.series.filter((x) => match(x.key)) ?? [];
    if (!hits.length) return [];
    const len = Math.max(...hits.map((h) => h.points.length));
    return Array.from({ length: len }, (_, i) => {
      let sum: number | null = null;
      for (const h of hits) {
        const v = h.points[i]?.[1];
        if (typeof v === 'number' && Number.isFinite(v)) sum = (sum ?? 0) + v;
      }
      return sum;
    });
  }
  const isNetRate = (k: string) => k.startsWith('host.net.') && (k.endsWith('.rx_bps') || k.endsWith('.tx_bps'));
  const cpuSpark = $derived(valuesOf(sparks, (k) => k === 'host.cpu.total'));
  const netSpark = $derived(valuesOf(sparks, isNetRate));
</script>

<Slot surface="dashboard-top" ctx={{ role }} />

{#if health.unreachable}
  <Banner kind="error" message={t('dashboard.unreachable')} />
{:else if health.value === null}
  <p class="muted">{t('dashboard.loading')}</p>
{:else if agent === 'mismatch'}
  <Banner kind="error" message={t('dashboard.agentMismatch')} />
{:else if agent !== 'up' || hostFailed}
  <Banner kind="error" message={t('dashboard.agentDown')} />
{/if}

<Greeting facts={summary?.facts ?? null} failed={summaryFailed} />

{#if live}<LivePaused {live} />{/if}

<Tiles {summary} failed={summaryFailed} {cpuSpark} {netSpark} />

<HostResources series={resources} failed={resourcesFailed} bind:range />

{#if showHost && host}
  <section class="card" aria-labelledby="host-title">
    <div class="card-head"><h2 id="host-title">{t('dashboard.host.title')}</h2></div>
    <dl class="facts">
      <dt>{t('dashboard.host.hostname')}</dt>
      <dd>{host.hostname}</dd>
      <dt>{t('dashboard.host.os')}</dt>
      <dd>{host.os}</dd>
      <dt>{t('dashboard.host.kernel')}</dt>
      <dd class="mono">{host.kernel}</dd>
      <dt>{t('dashboard.host.arch')}</dt>
      <dd class="mono">{host.arch}</dd>
      <dt>{t('dashboard.host.uptime')}</dt>
      <dd>{formatUptime(host.uptime_s)}</dd>
    </dl>
  </section>
{/if}

<RecentActivity ready={summary !== null || summaryFailed} />

<Slot surface="dashboard" ctx={{ role }} />
