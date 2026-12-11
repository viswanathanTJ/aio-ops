import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { flushSync } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/api/client.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/api/client.ts')>()),
  api: vi.fn()
}));
vi.mock('#lib/observe/api.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/observe/api.ts')>()),
  getSeries: vi.fn(),
  getDisks: vi.fn(),
  getTop: vi.fn(),
  getRetention: vi.fn(),
  putRetention: vi.fn()
}));

import { ApiFailure } from '#lib/api/client.ts';
import { session } from '#lib/auth/session.svelte.ts';
import { toasts } from '#lib/brand/index.ts';
import { navItems } from '#lib/nav/index.ts';
import {
  getDisks,
  getRetention,
  getSeries,
  getTop,
  putRetention,
  type DiskView,
  type SeriesResponse
} from '#lib/observe/api.ts';
import { overviewTiming } from '#lib/observe/overview/timing.ts';
import Page from '../../../routes/(app)/metrics/+page.svelte';
import DiskUsage from './DiskUsage.svelte';
import HostCharts from './HostCharts.svelte';
import Retention from './Retention.svelte';

const GB = 1024 ** 3;
const MB = 1024 ** 2;
const DAY = 86_400;
const RES: Record<string, SeriesResponse['resolution']> = { '1h': 'raw', '24h': '1m', '7d': '1m', '30d': '1h' };

function pts(avg: number[]): [number, number | null, number | null][] {
  return avg.map((v, i) => [i + 1, v, v + 5]);
}

function hostSeries(resolution: SeriesResponse['resolution'] = '1m'): SeriesResponse {
  const mk = (key: string, unit: string, avg: number[]) => ({ key, unit, points: pts(avg) });
  return {
    resolution,
    step_s: resolution === 'raw' ? 10 : 60,
    series: [
      mk('host.cpu.total', 'pct', [10, 20, 15]),
      mk('host.mem.used', 'bytes', [4 * GB, 5 * GB, 5.1 * GB]),
      mk('host.mem.cache', 'bytes', [1 * GB, 1.2 * GB, 1.4 * GB]),
      mk('host.net.eth0.rx_bps', 'bps', [1 * MB, 2 * MB, 3 * MB]),
      mk('host.net.eth0.tx_bps', 'bps', [1 * MB, 1 * MB, 1 * MB]),
      mk('host.net.eth1.rx_bps', 'bps', [1 * MB, 1 * MB, 1 * MB]),
      mk('host.net.eth1.tx_bps', 'bps', [0, 0, 0]),
      mk('host.diskio.sda.read_bps', 'bps', [2 * MB, 2 * MB, 2.1 * MB]),
      mk('host.diskio.sda.write_bps', 'bps', [6 * MB, 6 * MB, 6.4 * MB])
    ]
  };
}

function disk(over: Partial<DiskView> = {}): DiskView {
  return {
    mount: '/',
    fs_type: 'ext4',
    used: 58 * GB,
    total: 160 * GB,
    used_pct: 36.25,
    inodes_pct: 4.3,
    full_in_s: null,
    ...over
  };
}

function owner(role: 'owner' | 'admin' | 'viewer' | null) {
  session.value = role ? ({ user: { role }, csrf_token: 'x' } as never) : null;
}

beforeEach(() => {
  overviewTiming.firstTickMs = 0;
  vi.resetAllMocks();
  owner('owner');
  toasts.current = null;
  vi.mocked(getSeries).mockImplementation(async (_k, range) => hostSeries(RES[range]));
  vi.mocked(getDisks).mockResolvedValue([disk()]);
  vi.mocked(getTop).mockResolvedValue({ items: [] });
  vi.mocked(getRetention).mockResolvedValue({ raw_h: 24, m1_d: 7, h1_d: 90 });
  vi.mocked(putRetention).mockImplementation(async (r) => r);
});

describe('nav', () => {
  it('nav_has_metrics_after_overview', () => {
    const rows = navItems.map((i) => [i.order, i.label]);
    expect(rows.slice(0, 2)).toEqual([
      [0, 'nav.dashboard'],
      [200, 'observe.nav.metrics']
    ]);
    expect(navItems.find((i) => i.label === 'observe.nav.metrics')).toMatchObject({
      href: '/(app)/metrics',
      icon: 'monitoring'
    });
    const after = rows.slice(2).map(([o]) => o as number);
    expect(after.every((o) => o > 200)).toBe(true);
  });
});

describe('HostCharts', () => {
  it('host_charts_render_four_cards', () => {
    const { container } = render(HostCharts, { series: hostSeries(), failed: false });
    for (const name of ['CPU', 'Memory', 'Network', 'Disk I/O']) {
      expect(screen.getByRole('region', { name })).toBeInTheDocument();
    }
    expect(container.querySelectorAll('svg[role="img"]')).toHaveLength(4);
    // CPU caption is computed from the points: avg of avg, p95 of avg, max of max.
    expect(screen.getByText('avg 15 % · p95 20 % · max 25 %')).toBeVisible();
    expect(screen.getByText('5.1 GB · cache 1.4 GB')).toBeVisible();
    expect(screen.getByText('read 2.1 MB/s · write 6.4 MB/s')).toBeVisible();
    expect(container.innerHTML).not.toContain('style=');
  });

  it('host_charts_show_unavailable_when_failed', () => {
    render(HostCharts, { series: null, failed: true });
    expect(screen.getAllByText('Unavailable')).toHaveLength(4);
  });
});

describe('DiskUsage', () => {
  it('disk_table_flags_near_full_mount', () => {
    const long = '/var/lib/containers/storage/overlay-layers/aio-ops-example';
    render(DiskUsage, {
      disks: [
        disk(),
        disk({ mount: '/mnt/data', used: 84 * GB, total: 100 * GB, used_pct: 84, full_in_s: 12 * DAY }),
        disk({ mount: '/srv/full', used: 95 * GB, total: 100 * GB, used_pct: 95, inodes_pct: null }),
        disk({ mount: long, used_pct: 10 })
      ],
      failed: false
    });
    const row = (mount: string) => screen.getByText(mount).closest('tr') as HTMLElement;
    expect(within(row('/')).queryByText('Near full')).toBeNull();
    expect(within(row('/')).getByText('Not expected')).toBeVisible();
    expect(within(row('/mnt/data')).getByText('Near full')).toBeVisible(); // under 30 days
    expect(within(row('/mnt/data')).getByText('12 days')).toBeVisible();
    expect(within(row('/srv/full')).getByText('Near full')).toBeVisible(); // over 90 %
    expect(within(row(long)).queryByText('Near full')).toBeNull();
    expect(within(row(long)).getByRole('button', { name: 'Copy' })).toBeInTheDocument();
    expect(within(row('/')).queryByRole('button', { name: 'Copy' })).toBeNull();
    // The used bar is the brand Progress (scaleX), with the real figures as its label.
    expect(within(row('/')).getByRole('progressbar')).toHaveAttribute('aria-valuenow', String(58 * GB));
    expect(within(row('/')).getByText('58 / 160 GB')).toBeVisible();
  });

  it('disk_table_shows_empty_state', () => {
    render(DiskUsage, { disks: [], failed: false });
    expect(screen.getByText('No disks reported yet')).toBeVisible();
  });
});

describe('metrics page', () => {
  it('page_makes_one_series_call_and_one_each_for_disks_top_and_settings_is_lazy', async () => {
    render(Page);
    await screen.findByRole('region', { name: 'Network' });
    await screen.findByText('/');
    await waitFor(() => expect(getTop).toHaveBeenCalledTimes(1));
    expect(getSeries).toHaveBeenCalledTimes(1);
    expect(getSeries).toHaveBeenCalledWith(
      ['host.cpu.total', 'host.mem.used', 'host.mem.cache', 'host.net.', 'host.diskio.'],
      '24h',
      { background: true }
    );
    expect(getDisks).toHaveBeenCalledTimes(1);
    expect(getRetention).not.toHaveBeenCalled();
    expect(await screen.findByText('1 min')).toBeVisible();
  });

  it('page_splits_into_three_series_calls_when_over_sixteen_resolve', async () => {
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (keys.length > 4) throw new ApiFailure(400, 'validation', 'keys must resolve to at most 16 series.');
      const all = hostSeries(RES[range]);
      return { ...all, series: all.series.filter((s) => keys.some((k) => s.key === k || (k.endsWith('.') && s.key.startsWith(k)))) };
    });
    const { container } = render(Page);
    await waitFor(() => expect(container.querySelectorAll('svg[role="img"]')).toHaveLength(4));
    const calls = vi.mocked(getSeries).mock.calls;
    expect(calls).toHaveLength(4); // the failed single call, then the three groups
    expect(calls[1][0]).toEqual(['host.cpu.total', 'host.mem.used', 'host.mem.cache']);
    expect(calls[2][0]).toEqual(['host.net.']);
    expect(calls[3][0]).toEqual(['host.diskio.']);
    expect(screen.getByText('read 2.1 MB/s · write 6.4 MB/s')).toBeVisible();
  });

  it('net_prefix_alone_failing_leaves_the_other_charts_rendered', async () => {
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (keys.length > 4 || keys.includes('host.net.')) {
        throw new ApiFailure(400, 'validation', 'keys must resolve to at most 16 series.');
      }
      const all = hostSeries(RES[range]);
      return { ...all, series: all.series.filter((s) => keys.some((k) => s.key === k || (k.endsWith('.') && s.key.startsWith(k)))) };
    });
    const { container } = render(Page);
    const net = await screen.findByRole('region', { name: 'Network' });
    await waitFor(() => expect(within(net).getByText('Unavailable')).toBeVisible());
    for (const name of ['CPU', 'Memory', 'Disk I/O']) {
      const card = screen.getByRole('region', { name });
      expect(within(card).queryByText('Unavailable')).toBeNull();
    }
    expect(container.querySelectorAll('svg[role="img"]')).toHaveLength(3);
    expect(screen.getByText('read 2.1 MB/s · write 6.4 MB/s')).toBeVisible();
    expect(screen.getByText('5.1 GB · cache 1.4 GB')).toBeVisible();
  });

  it('diskio_prefix_alone_failing_leaves_cpu_and_memory_rendered', async () => {
    vi.mocked(getSeries).mockImplementation(async (keys, range) => {
      if (keys.length > 4 || keys.includes('host.diskio.')) {
        throw new ApiFailure(400, 'validation', 'keys must resolve to at most 16 series.');
      }
      const all = hostSeries(RES[range]);
      return { ...all, series: all.series.filter((s) => keys.some((k) => s.key === k || (k.endsWith('.') && s.key.startsWith(k)))) };
    });
    const { container } = render(Page);
    const io = await screen.findByRole('region', { name: 'Disk I/O' });
    await waitFor(() => expect(within(io).getByText('Unavailable')).toBeVisible());
    for (const name of ['CPU', 'Memory', 'Network']) {
      expect(within(screen.getByRole('region', { name })).queryByText('Unavailable')).toBeNull();
    }
    expect(container.querySelectorAll('svg[role="img"]')).toHaveLength(3);
  });

  it('live_paused_note_shows_at_1h_only', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      render(Page);
      await vi.advanceTimersByTimeAsync(0);
      screen.getByRole('radio', { name: '1h' }).click();
      flushSync();
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(900_000);
      expect(screen.getByText('Live updates paused. Click to resume.')).toBeVisible();
      screen.getByRole('radio', { name: '24h' }).click();
      flushSync();
      await vi.advanceTimersByTimeAsync(0);
      expect(screen.queryByText('Live updates paused. Click to resume.')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('range_change_reloads_and_shows_resolution', async () => {
    render(Page);
    expect(await screen.findByText('1 min')).toBeVisible();
    screen.getByRole('radio', { name: '1h' }).click();
    flushSync();
    expect(await screen.findByText('10 s samples')).toBeVisible();
    screen.getByRole('radio', { name: '30d' }).click();
    flushSync();
    expect(await screen.findByText('1 h')).toBeVisible();
    const last = vi.mocked(getSeries).mock.calls.at(-1)!;
    expect(last[1]).toBe('30d');
    expect(last[2]?.background).not.toBe(true);
  });

  it('first_tick_waits_one_second', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      overviewTiming.firstTickMs = 1000;
      const view = render(Page);
      await vi.advanceTimersByTimeAsync(999);
      expect(getSeries).not.toHaveBeenCalled();
      expect(getDisks).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(getSeries).toHaveBeenCalledTimes(1);
      view.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('long_ranges_do_not_poll', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      render(Page);
      await vi.advanceTimersByTimeAsync(0);
      expect(getSeries).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(35_000);
      expect(getSeries).toHaveBeenCalledTimes(1); // 24h: refreshes only on change
      expect(getDisks).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  describe('polling', () => {
    const fake = () => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });

    it('polls_every_ten_seconds_at_1h', async () => {
      fake();
      try {
        const view = render(Page);
        await vi.advanceTimersByTimeAsync(0);
        screen.getByRole('radio', { name: '1h' }).click();
        flushSync();
        await vi.advanceTimersByTimeAsync(0);
        const base = vi.mocked(getSeries).mock.calls.length;
        await vi.advanceTimersByTimeAsync(10_000);
        expect(getSeries).toHaveBeenCalledTimes(base + 1);
        await vi.advanceTimersByTimeAsync(10_000);
        expect(getSeries).toHaveBeenCalledTimes(base + 2);
        expect(vi.mocked(getSeries).mock.calls.at(-1)![2]).toEqual({ background: true });
        view.unmount();
      } finally {
        vi.useRealTimers();
      }
    });

    it('switching_from_1h_to_24h_stops_polling', async () => {
      fake();
      try {
        const view = render(Page);
        await vi.advanceTimersByTimeAsync(0);
        screen.getByRole('radio', { name: '1h' }).click();
        flushSync();
        await vi.advanceTimersByTimeAsync(10_000);
        screen.getByRole('radio', { name: '24h' }).click();
        flushSync();
        await vi.advanceTimersByTimeAsync(0);
        const base = vi.mocked(getSeries).mock.calls.length;
        await vi.advanceTimersByTimeAsync(35_000);
        expect(getSeries).toHaveBeenCalledTimes(base);
        view.unmount();
      } finally {
        vi.useRealTimers();
      }
    });

    it('unmount_stops_polling', async () => {
      fake();
      try {
        const view = render(Page);
        await vi.advanceTimersByTimeAsync(0);
        screen.getByRole('radio', { name: '1h' }).click();
        flushSync();
        await vi.advanceTimersByTimeAsync(0);
        view.unmount();
        const base = vi.mocked(getSeries).mock.calls.length;
        await vi.advanceTimersByTimeAsync(35_000);
        expect(getSeries).toHaveBeenCalledTimes(base);
      } finally {
        vi.useRealTimers();
      }
    });

    it('tick_skips_a_duplicate_request_while_the_range_load_is_pending', async () => {
      fake();
      try {
        render(Page);
        await vi.advanceTimersByTimeAsync(0);
        let release!: () => void;
        const gate = new Promise<void>((res) => (release = res));
        vi.mocked(getSeries).mockImplementation(async (_k, range) => {
          await gate;
          return hostSeries(RES[range]);
        });
        const base = vi.mocked(getSeries).mock.calls.length;
        screen.getByRole('radio', { name: '1h' }).click();
        flushSync();
        await vi.advanceTimersByTimeAsync(30_000); // three ticks while the 1h load hangs
        expect(getSeries).toHaveBeenCalledTimes(base + 1);
        release();
        await vi.advanceTimersByTimeAsync(0);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  it('top_consumers_hidden_when_empty', async () => {
    render(Page);
    await waitFor(() => expect(getTop).toHaveBeenCalled());
    await screen.findByText('/');
    expect(screen.queryByRole('region', { name: 'Top consumers' })).toBeNull();
  });

  it('top_consumers_shown_when_the_list_has_items', async () => {
    vi.mocked(getTop).mockResolvedValue({
      items: [{ key: 'ctr.api', label: 'api', value: 12, unit: 'pct', trend: [1, 2, 3] }]
    });
    render(Page);
    const region = await screen.findByRole('region', { name: 'Top consumers' });
    expect(within(region).getByText('api')).toBeVisible();
    expect(within(region).getByText('12 %')).toBeVisible();
  });

  it('retention_card_owner_only', async () => {
    const view = render(Page);
    expect(await screen.findByRole('button', { name: /Keep metrics/ })).toBeInTheDocument();
    view.unmount();
    owner('admin');
    render(Page);
    await screen.findByRole('region', { name: 'Network' });
    expect(screen.queryByRole('button', { name: /Keep metrics/ })).toBeNull();
    expect(getRetention).not.toHaveBeenCalled();
  });
});

describe('Retention', () => {
  async function open() {
    render(Retention);
    screen.getByRole('button', { name: /Keep metrics/ }).click();
    flushSync();
    return {
      raw: (await screen.findByLabelText('10 s samples (hours)')) as HTMLInputElement,
      m1: screen.getByLabelText('1 minute averages (days)') as HTMLInputElement,
      h1: screen.getByLabelText('1 hour averages (days)') as HTMLInputElement
    };
  }

  it('retention_fields_are_mobile_ready', async () => {
    const { raw } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    expect(raw).toHaveAttribute('type', 'number');
    expect(raw).toHaveAttribute('inputmode', 'numeric');
    expect(raw).toHaveAttribute('enterkeyhint', 'done');
    expect(raw).toHaveAttribute('autocomplete', 'off');
    expect(screen.getByText('1 to 72')).toBeVisible();
    expect(screen.getByText('7 to 730')).toBeVisible();
  });

  it('retention_rejects_out_of_range_client_side', async () => {
    const { raw, m1 } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    await fireEvent.input(raw, { target: { value: '73' } });
    screen.getByRole('button', { name: 'Save' }).click();
    flushSync();
    expect(await screen.findByText('Enter a whole number from 1 to 72')).toBeVisible();
    expect(raw).toHaveAttribute('aria-invalid', 'true');
    expect(m1).not.toHaveAttribute('aria-invalid');
    expect(putRetention).not.toHaveBeenCalled();
    expect(toasts.current).toBeNull();
  });

  it('retention_rejects_a_blank_or_fractional_value', async () => {
    const { raw, h1 } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    await fireEvent.input(raw, { target: { value: '' } });
    await fireEvent.input(h1, { target: { value: '90.5' } });
    screen.getByRole('button', { name: 'Save' }).click();
    flushSync();
    await waitFor(() => expect(raw).toHaveAttribute('aria-invalid', 'true'));
    expect(h1).toHaveAttribute('aria-invalid', 'true');
    expect(putRetention).not.toHaveBeenCalled();
  });

  it('retention_save_calls_put_and_toasts', async () => {
    const { raw, m1, h1 } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    await fireEvent.input(raw, { target: { value: '48' } });
    await fireEvent.input(m1, { target: { value: '14' } });
    await fireEvent.input(h1, { target: { value: '365' } });
    screen.getByRole('button', { name: 'Save' }).click();
    flushSync();
    await waitFor(() => expect(putRetention).toHaveBeenCalledWith({ raw_h: 48, m1_d: 14, h1_d: 365 }));
    await waitFor(() => expect(toasts.current?.msg).toBe('Metrics retention saved'));
  });

  it('retention_marks_the_field_the_server_names', async () => {
    vi.mocked(putRetention).mockRejectedValue(new ApiFailure(400, 'validation', 'm1_d must be 1 to 30.'));
    const { raw, m1 } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    screen.getByRole('button', { name: 'Save' }).click();
    flushSync();
    expect(await screen.findByText('m1_d must be 1 to 30.')).toBeVisible();
    expect(m1).toHaveAttribute('aria-invalid', 'true');
    expect(raw).not.toHaveAttribute('aria-invalid');
    expect(toasts.current).toBeNull();
  });

  it('retention_shows_the_server_message_for_a_400_naming_no_field', async () => {
    vi.mocked(putRetention).mockRejectedValue(new ApiFailure(400, 'validation', 'Windows must not shrink by more than half.'));
    const { raw } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    screen.getByRole('button', { name: 'Save' }).click();
    flushSync();
    expect(await screen.findByText('Windows must not shrink by more than half.')).toBeVisible();
    expect(screen.queryByText('Could not save. Try again.')).toBeNull();
  });

  it('retention_sudo_cancel_is_a_silent_cancel', async () => {
    vi.mocked(putRetention).mockRejectedValue(new ApiFailure(403, 'sudo_required', 'Confirm your password.'));
    const { raw } = await open();
    await waitFor(() => expect(raw.value).toBe('24'));
    const save = screen.getByRole('button', { name: 'Save' });
    save.click();
    flushSync();
    await waitFor(() => expect(putRetention).toHaveBeenCalled());
    await waitFor(() => expect(save).not.toHaveAttribute('aria-busy', 'true'));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByText('Could not save. Try again.')).toBeNull();
    expect(toasts.current).toBeNull();
  });

  it('retention_reopening_after_a_failed_load_retries', async () => {
    vi.mocked(getRetention).mockRejectedValueOnce(new Error('offline'));
    render(Retention);
    const toggle = screen.getByRole('button', { name: /Keep metrics/ });
    toggle.click();
    flushSync();
    expect(await screen.findByText('Could not load the current settings.')).toBeVisible();
    toggle.click(); // close
    flushSync();
    toggle.click(); // reopen
    flushSync();
    expect(await screen.findByLabelText('10 s samples (hours)')).toHaveValue(24);
    expect(getRetention).toHaveBeenCalledTimes(2);
  });
});
