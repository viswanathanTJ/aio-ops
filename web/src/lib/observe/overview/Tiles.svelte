<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import type { MetricsSummary } from '../api.ts';
  import { bytes, bytesOf, duration, pct, rate } from '../format.ts';
  import MetricTile from '../MetricTile.svelte';

  const p: {
    summary: MetricsSummary | null;
    failed: boolean;
    cpuSpark?: (number | null)[];
    netSpark?: (number | null)[];
  } = $props();

  const DASH = '—';
  /** A disk at or above this percent, or due to fill within 30 days, is flagged. */
  const NEAR_FULL_PCT = 90;
  const NEAR_FULL_S = 30 * 86_400;

  const has = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v);
  const load = (v: number | null | undefined) => (has(v) ? v.toFixed(2) : DASH);

  const cpu = $derived.by(() => {
    const c = p.summary?.cpu;
    const [one, five, fifteen] = c?.load ?? [];
    return {
      value: has(c?.total_pct) ? pct(c.total_pct) : DASH,
      sub: c ? t('observe.tile.load', { one: load(one), five: load(five), fifteen: load(fifteen) }) : undefined
    };
  });

  const mem = $derived.by(() => {
    const m = p.summary?.mem;
    if (!m) return { value: DASH, sub: undefined };
    const sub = [
      has(m.cache) ? t('observe.tile.cache', { size: bytes(m.cache) }) : null,
      has(m.swap_used) ? t('observe.tile.swap', { size: bytes(m.swap_used) }) : null
    ].filter((s) => s !== null);
    return { value: has(m.used) && m.total > 0 ? bytesOf(m.used, m.total) : DASH, sub: sub.join(' · ') || undefined };
  });

  const disk = $derived.by(() => {
    const d = p.summary?.disk;
    if (!d) return { label: t('observe.tile.disk', { mount: '/' }), value: DASH, sub: undefined, warn: undefined };
    const sub = [
      has(d.growth_bytes_per_week) && d.growth_bytes_per_week > 0
        ? t('observe.tile.growth', { size: bytes(d.growth_bytes_per_week) })
        : null,
      has(d.full_in_s) ? t('observe.tile.fullIn', { when: duration(d.full_in_s) }) : null
    ].filter((s) => s !== null);
    const nearFull = d.used_pct >= NEAR_FULL_PCT || (has(d.full_in_s) && d.full_in_s < NEAR_FULL_S);
    return {
      label: t('observe.tile.disk', { mount: d.mount }),
      value: bytesOf(d.used, d.total),
      sub: sub.join(' · ') || undefined,
      warn: nearFull ? t('observe.disk.nearFull') : undefined
    };
  });

  const net = $derived.by(() => {
    const n = p.summary?.net;
    if (!n) return { value: DASH, sub: undefined };
    const sub = [
      has(n.rx_bps) && has(n.tx_bps) ? t('observe.tile.netSub', { rx: rate(n.rx_bps), tx: rate(n.tx_bps) }) : null,
      t('observe.tile.month', { size: bytes(n.month_bytes) })
    ].filter((s) => s !== null);
    return { value: has(n.rx_bps) && has(n.tx_bps) ? rate(n.rx_bps + n.tx_bps) : DASH, sub: sub.join(' · ') };
  });
</script>

{#if !p.summary && p.failed}
  <p class="muted unavailable">{t('observe.overview.unavailable')}</p>
{:else}
  <div class="tiles">
    <MetricTile icon="memory" label={t('observe.tile.cpu')} value={cpu.value} sub={cpu.sub} spark={p.cpuSpark} />
    <MetricTile icon="memory_alt" label={t('observe.tile.memory')} value={mem.value} sub={mem.sub} />
    <MetricTile icon="hard_drive" label={disk.label} value={disk.value} sub={disk.sub} warn={disk.warn} />
    <MetricTile icon="swap_vert" label={t('observe.tile.network')} value={net.value} sub={net.sub} spark={p.netSpark} />
  </div>
{/if}

<style>
  /* 1-up on phones, 2-up from 600 px, 4-up from 1100 px; minmax(0,1fr) so no tile forces overflow. */
  .tiles {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: var(--b-s4);
    min-width: 0;
  }
  .tiles > :global(*) {
    min-width: 0;
  }
  @media (min-width: 600px) {
    .tiles {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @media (min-width: 1100px) {
    .tiles {
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
  }
  .unavailable {
    margin: 0;
  }
</style>
