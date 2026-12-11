import { render, screen, waitFor, within } from '@testing-library/svelte';
import { flushSync } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/api/client.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/api/client.ts')>()),
  getHealth: vi.fn(),
  getHost: vi.fn(),
  api: vi.fn()
}));
vi.mock('#lib/observe/api.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/observe/api.ts')>()),
  getSummary: vi.fn(),
  getSeries: vi.fn(),
  getEvents: vi.fn()
}));
vi.mock('#lib/slots/dashboard/index.ts', () => ({ entries: [] }));
vi.mock('#lib/slots/dashboard-top/index.ts', async () => {
  const probe = (await import('#lib/slots/Probe.test.svelte')).default;
  return { entries: [{ id: 'top-probe', order: 10, load: async () => ({ default: probe }) }] };
});

import { ApiFailure, api, getHealth, getHost } from '#lib/api/client.ts';
import { resetHealth } from '#lib/health.svelte.ts';
import { getEvents, getSeries, getSummary, type MetricsSummary, type SeriesResponse } from '#lib/observe/api.ts';
import Page from '../../../routes/(app)/+page.svelte';
import Greeting from './Greeting.svelte';
import { overviewTiming } from './timing.ts';

const GB = 1024 ** 3;
const MB = 1024 ** 2;

function summary(over: Partial<MetricsSummary> = {}): MetricsSummary {
  return {
    cpu: { total_pct: 23.2, load: [0.84, 1.02, 0.97] },
    mem: { used: 5.1 * GB, total: 8 * GB, cache: 1.4 * GB, swap_used: 120 * MB },
    disk: {
      mount: '/',
      used: 58 * GB,
      total: 160 * GB,
      used_pct: 36.25,
      growth_bytes_per_week: 1.2 * GB,
      full_in_s: Math.round(19 * 30.44 * 86_400)
    },
    net: { rx_bps: 3.1 * MB, tx_bps: 1.1 * MB, month_bytes: 412 * GB },
    facts: { cpus: 4, mem_total: 8 * GB, uptime_s: 41 * 86_400, users: 2, updates_pending: 12, reboot_required: true },
    guard_active: false,
    sampled_at: 1_700_000_000,
    ...over
  };
}

function series(keys: string[], resolution: SeriesResponse['resolution'] = '1m'): SeriesResponse {
  return {
    resolution,
    step_s: 60,
    series: keys.map((key) => ({
      key,
      unit: key.endsWith('_bps') ? 'bps' : 'pct',
      points: [
        [1, 10, 12],
        [2, 20, 25],
        [3, 15, 18]
      ]
    }))
  };
}

/** The resolution the server would pick for a range. */
const RES: Record<string, SeriesResponse['resolution']> = { '1h': 'raw', '24h': '1m', '7d': '1m', '30d': '1h' };

const host = { hostname: 'box-1', os: 'Linux 6', kernel: '6.1.0', arch: 'x86_64', uptime_s: 93784 };

beforeEach(() => {
  overviewTiming.firstTickMs = 0;
  vi.resetAllMocks();
  resetHealth();
  vi.mocked(getHealth).mockResolvedValue({ status: 'ok', version: '0.0.0', agent: 'up' });
  vi.mocked(getHost).mockResolvedValue(host);
  vi.mocked(getSummary).mockResolvedValue(summary());
  vi.mocked(getSeries).mockImplementation(async (keys, range) =>
    series(
      keys.flatMap((k) => (k === 'host.net.' ? ['host.net.eth0.rx_bps', 'host.net.eth0.tx_bps'] : [k])),
      RES[range]
    )
  );
  vi.mocked(getEvents).mockResolvedValue({ items: [], next_cursor: null });
  vi.mocked(api).mockResolvedValue({ entries: [], next_cursor: null });
});

describe('overview page', () => {
  it('dashboard_top_slot_renders_first', async () => {
    const { container } = render(Page);
    expect(await screen.findByTestId('probe')).toBeInTheDocument();
    expect(container.firstElementChild).toHaveAttribute('data-slot', 'top-probe');
  });

  it('tiles_show_summary_values', async () => {
    const { container } = render(Page);
    expect(await screen.findByText('23 %')).toBeVisible();
    expect(screen.getByText('5.1 / 8 GB')).toBeVisible();
    expect(screen.getByText('58 / 160 GB')).toBeVisible();
    expect(screen.getByText(/full in ~19 mo/)).toBeVisible();
    expect(screen.getByText(/load 0\.84 · 1\.02 · 0\.97/)).toBeVisible();
    expect(screen.getByText('4.2 MB/s')).toBeVisible();
    expect(screen.getByText(/412 GB this month/)).toBeVisible();
    // Sparklines for CPU and network; the resources chart is the third svg.
    await waitFor(() => expect(container.querySelectorAll('svg.spark')).toHaveLength(2));
    // The disk is far from full: no warning.
    expect(screen.queryByText('Near full')).toBeNull();
    await screen.findByText('box-1');
    expect(container.innerHTML).not.toContain('style=');
  });

  it('disk_tile_warns_when_nearly_full', async () => {
    const s = summary();
    vi.mocked(getSummary).mockResolvedValue({ ...s, disk: { ...s.disk!, used: 155.2 * GB, used_pct: 97, full_in_s: null } });
    render(Page);
    const warn = await screen.findByText('Near full');
    expect(warn.closest('.tile')).toHaveClass('warn');
    expect(screen.queryAllByRole('alert')).toHaveLength(0);
  });

  it('host_resources_switches_range', async () => {
    render(Page);
    const region = await screen.findByRole('region', { name: 'Resources' });
    await waitFor(() =>
      expect(getSeries).toHaveBeenCalledWith(['host.cpu.total', 'host.mem.used_pct', 'host.net.'], '24h', {
        background: true
      })
    );
    expect(await within(region).findByText('1 min')).toBeVisible();
    const before = vi.mocked(getSeries).mock.calls.length;

    within(region).getByRole('radio', { name: '30d' }).click();
    flushSync();
    await waitFor(() => expect(vi.mocked(getSeries).mock.calls.length).toBeGreaterThan(before));
    const call = vi.mocked(getSeries).mock.calls[before];
    expect(call[0]).toEqual(['host.cpu.total', 'host.mem.used_pct']);
    expect(call[1]).toBe('30d');
    expect(call[2]?.background).not.toBe(true); // a range change is a foreground request
    expect(await within(region).findByText('1 h')).toBeVisible();
    expect(within(region).getByRole('radio', { name: '30d' })).toHaveAttribute('aria-checked', 'true');
  });

  it('page_load_makes_one_request_per_observe_endpoint', async () => {
    const { container } = render(Page);
    await screen.findByText('23 %');
    await screen.findByText('box-1');
    await waitFor(() => expect(container.querySelectorAll('svg.spark')).toHaveLength(2));
    // One summary and one series request (the sparklines share it at 24h), events and audit once.
    expect(getSummary).toHaveBeenCalledTimes(1);
    expect(getSeries).toHaveBeenCalledTimes(1);
    expect(getEvents).toHaveBeenCalledTimes(1);
    expect(api).toHaveBeenCalledTimes(1);
  });

  it('splits_the_series_request_when_the_server_answers_400_validation', async () => {
    const tooMany = new ApiFailure(400, 'validation', 'keys must resolve to at most 16 series.');
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (keys.length > 2) throw tooMany;
      return series(
        keys.flatMap((k) => (k === 'host.net.' ? ['host.net.eth0.rx_bps', 'host.net.eth0.tx_bps'] : [k])),
        RES[range]
      );
    });
    const { container } = render(Page);
    await waitFor(() => expect(container.querySelectorAll('svg.spark')).toHaveLength(2));
    const calls = vi.mocked(getSeries).mock.calls.map((c) => c[0]);
    expect(calls).toEqual([
      ['host.cpu.total', 'host.mem.used_pct', 'host.net.'],
      ['host.cpu.total', 'host.mem.used_pct'],
      ['host.net.']
    ]);
    expect(screen.queryByText('Unavailable')).toBeNull();
  });

  it('only_the_failing_group_is_unavailable_after_a_split', async () => {
    const tooMany = new ApiFailure(400, 'validation', 'keys must resolve to at most 16 series.');
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (keys.includes('host.net.')) throw tooMany;
      return series(keys, RES[range]);
    });
    const { container } = render(Page);
    const region = await screen.findByRole('region', { name: 'Resources' });
    await waitFor(() => expect(region.querySelector('svg[role="img"]')).not.toBeNull());
    expect(within(region).queryByText('Unavailable')).toBeNull();
    expect(container.querySelectorAll('svg.spark')).toHaveLength(1); // CPU only
  });

  it('poll_does_not_reload_the_chart_on_ranges_above_1h', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      render(Page);
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(0);
      const resourceCalls = () => vi.mocked(getSeries).mock.calls.filter((c) => c[0].includes('host.mem.used_pct')).length;
      expect(resourceCalls()).toBe(1);
      await vi.advanceTimersByTimeAsync(30_000);
      expect(resourceCalls()).toBe(1);
      expect(vi.mocked(getSummary).mock.calls.length).toBeGreaterThan(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('first_tick_waits_after_mount_and_is_cancelled_by_leaving', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      overviewTiming.firstTickMs = 1000;
      const view = render(Page);
      await vi.advanceTimersByTimeAsync(999);
      expect(getSummary).not.toHaveBeenCalled();
      expect(getSeries).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(getSummary).toHaveBeenCalledTimes(1);
      expect(getSeries).toHaveBeenCalledTimes(1);
      view.unmount();

      vi.mocked(getSummary).mockClear();
      const left = render(Page);
      await vi.advanceTimersByTimeAsync(500);
      left.unmount();
      await vi.advanceTimersByTimeAsync(2000);
      expect(getSummary).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('host_resources_failed_range_change_drops_the_old_chart', async () => {
    render(Page);
    const region = await screen.findByRole('region', { name: 'Resources' });
    expect(await within(region).findByText('1 min')).toBeVisible();
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (range === '30d') throw new Error('offline');
      return series(keys, RES[range]);
    });
    within(region).getByRole('radio', { name: '30d' }).click();
    flushSync();
    expect(await within(region).findByText('Unavailable')).toHaveClass('muted');
    expect(within(region).queryByText('1 min')).toBeNull();
    expect(region.querySelector('svg')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('recent_activity_merges_events_and_audit_newest_first', async () => {
    vi.mocked(getEvents).mockResolvedValue({
      items: [
        { id: 2, ts: 300, kind: 'disk.near_full', severity: 'warning', subject: '/ at 91 %', data: {} },
        { id: 1, ts: 100, kind: 'host.reboot_required', severity: 'info', subject: 'Reboot required', data: {} }
      ],
      next_cursor: null
    });
    const iso = (s: number) => new Date(s * 1000).toISOString().replace('Z', '123Z');
    const row = (seq: number, ts: number, action: string) => ({
      seq,
      ts: iso(ts),
      action,
      actor_kind: 'user',
      result: 'ok',
      hash: 'aa',
      prev_hash: 'bb',
      summary: {}
    });
    vi.mocked(api).mockResolvedValue({ entries: [row(9, 400, 'auth.signin'), row(8, 200, 'passkey.added')], next_cursor: null });
    render(Page);

    const region = await screen.findByRole('region', { name: 'Recent activity' });
    await waitFor(() => expect(within(region).getAllByRole('listitem')).toHaveLength(4));
    const texts = within(region)
      .getAllByRole('listitem')
      .map((li) => li.textContent ?? '');
    expect(texts[0]).toContain('Signed in');
    expect(texts[0]).toContain('audit auth.signin');
    expect(texts[1]).toContain('/ at 91 %');
    expect(texts[1]).toContain('event disk.near_full');
    expect(texts[2]).toContain('Passkey added');
    expect(texts[3]).toContain('event host.reboot_required');
    expect(getEvents).toHaveBeenCalledWith({ limit: 8 });
    expect(api).toHaveBeenCalledWith('GET', '/api/audit?limit=8');
    expect(within(region).getByRole('link', { name: 'Audit log' })).toHaveAttribute('href', '/audit');
  });

  it('overview_agent_down_keeps_banner_and_tiles', async () => {
    vi.mocked(getHealth).mockResolvedValue({ status: 'ok', version: '0.0.0', agent: 'down' });
    const s = summary();
    vi.mocked(getSummary).mockResolvedValue({ ...s, disk: null, cpu: { total_pct: null, load: [null, null, null] } });
    render(Page);
    expect(await screen.findByRole('alert')).toHaveTextContent("The agent isn't running. Host details are unavailable.");
    expect(await screen.findByText('5.1 / 8 GB')).toBeVisible();
    expect(screen.getByText('CPU')).toBeVisible();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.queryByText('Hostname')).toBeNull();
    expect(getHost).not.toHaveBeenCalled();
  });

  it('recent_activity_waits_until_near_the_viewport', async () => {
    let fire: (hit: boolean) => void = () => {};
    let disconnected = false;
    class FakeIO {
      constructor(cb: (e: { isIntersecting: boolean }[]) => void) {
        fire = (hit) => cb([{ isIntersecting: hit }]);
      }
      observe() {}
      disconnect() {
        disconnected = true;
      }
    }
    vi.stubGlobal('IntersectionObserver', FakeIO);
    try {
      render(Page);
      await screen.findByText('23 %');
      expect(getEvents).not.toHaveBeenCalled();
      expect(api).not.toHaveBeenCalled();
      fire(false);
      expect(getEvents).not.toHaveBeenCalled();
      fire(true);
      await waitFor(() => expect(api).toHaveBeenCalledWith('GET', '/api/audit?limit=8'));
      expect(getEvents).toHaveBeenCalledTimes(1);
      expect(disconnected).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('observe_failures_render_muted_unavailable_without_alert', async () => {
    vi.mocked(getSummary).mockRejectedValue(new Error('offline'));
    vi.mocked(getSeries).mockImplementation(() => {
      throw new Error('sync failure');
    });
    vi.mocked(getEvents).mockRejectedValue(new Error('offline'));
    vi.mocked(api).mockRejectedValue(new Error('offline'));
    render(Page);
    expect(await screen.findByText('box-1')).toBeVisible();
    await waitFor(() => expect(screen.getAllByText('Unavailable').length).toBeGreaterThanOrEqual(3));
    for (const el of screen.getAllByText('Unavailable')) expect(el).toHaveClass('muted');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('only_the_host_card_heading_mentions_host', async () => {
    render(Page);
    await screen.findByText('box-1');
    await screen.findByText('23 %');
    const withHost = screen.getAllByRole('heading').filter((h) => /host/i.test(h.textContent ?? ''));
    expect(withHost.map((h) => h.textContent)).toEqual(['Host']);
    expect(screen.queryAllByText(/hostname/i).map((e) => e.textContent)).toEqual(['Hostname']);
  });
});

describe('greeting', () => {
  const morning = new Date(2026, 0, 5, 9, 0);

  it('greeting_hides_updates_when_unknown', () => {
    const facts = { ...summary().facts, updates_pending: null };
    const { container } = render(Greeting, { facts, failed: false, now: morning });
    expect(screen.getByText('Good morning')).toBeVisible();
    expect(container.textContent).not.toMatch(/updates? pending/);
    expect(container.textContent).toContain('4 vCPU');
    expect(container.textContent).toContain('2 users logged in');
  });

  it('greeting_shows_facts_reboot_chip_and_refresh_hint', () => {
    const { container } = render(Greeting, { facts: summary().facts, failed: false, now: new Date(2026, 0, 5, 19, 0) });
    expect(screen.getByText('Good evening')).toBeVisible();
    expect(container.textContent).toContain('12 updates pending');
    expect(container.textContent).toContain('8 GB');
    expect(container.textContent).toContain('up 41 days');
    expect(screen.getByText('reboot required')).toBeVisible();
    expect(screen.getByText('Refreshes every 10 s while this tab is visible')).toBeVisible();
    expect(container.innerHTML).not.toContain('style=');
  });

  it('greeting_hides_zero_facts_before_the_first_sample', () => {
    const facts = { cpus: 0, mem_total: 0, uptime_s: 0, users: 0, updates_pending: null, reboot_required: false };
    const { container } = render(Greeting, { facts, failed: false, now: morning });
    expect(screen.getByText('Good morning')).toBeVisible();
    expect(container.textContent).not.toContain('0 vCPU');
  });

  it('greeting_shows_unavailable_when_the_summary_failed', () => {
    render(Greeting, { facts: null, failed: true, now: new Date(2026, 0, 5, 14, 0) });
    expect(screen.getByText('Good afternoon')).toBeVisible();
    expect(screen.getByText('Unavailable')).toHaveClass('muted');
  });
});

describe('recent activity labels', () => {
  it('recent_activity_maps_event_kinds_to_labels_and_falls_back_to_the_subject', async () => {
    vi.mocked(getEvents).mockResolvedValue({
      items: [
        { id: 4, ts: 400, kind: 'agent.down', severity: 'critical', subject: 'agent', data: {} },
        { id: 3, ts: 300, kind: 'self.resource_guard', severity: 'warning', subject: 'guard', data: {} },
        { id: 2, ts: 200, kind: 'metrics.series_limit', severity: 'warning', subject: 'series', data: {} },
        { id: 1, ts: 100, kind: 'disk.near_full', severity: 'warning', subject: '/ at 91 %', data: {} }
      ],
      next_cursor: null
    });
    render(Page);
    expect(await screen.findByText('Agent down')).toBeVisible();
    expect(screen.getByText('Memory guard active')).toBeVisible();
    expect(screen.getByText('Too many metric series')).toBeVisible();
    expect(screen.getByText('/ at 91 %')).toBeVisible();
    expect(screen.queryByText('agent')).toBeNull();
  });
});
