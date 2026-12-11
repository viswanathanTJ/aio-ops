import { render } from '@testing-library/svelte';
import { flushSync } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { clearSession } from '#lib/auth/session.svelte.ts';
import { getEvents, getSeries, getSummary, putRetention } from './api.ts';
import { ago, byUnit, bytes, bytesOf, duration, pct, rate } from './format.ts';
import { createLive } from './live.svelte.ts';
import LivePaused from './LivePaused.svelte';
import MetricTile from './MetricTile.svelte';
import RangeSeg from './RangeSeg.svelte';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('#lib/access/client-hook.ts', () => ({ handleAccessError: vi.fn() }));

const fetchMock = vi.fn<typeof fetch>();

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
}

/** A document stand-in whose visibility the test flips. */
function fakeDoc(state: 'visible' | 'hidden' = 'visible') {
  const target = new EventTarget() as EventTarget & { visibilityState: string };
  target.visibilityState = state;
  return {
    doc: target as unknown as Document,
    set(next: 'visible' | 'hidden') {
      target.visibilityState = next;
      target.dispatchEvent(new Event('visibilitychange'));
    }
  };
}

function fakeWin() {
  return new EventTarget() as unknown as Window;
}

/** Lets the microtasks of a finished tick settle. */
async function settle() {
  for (let i = 0; i < 5; i++) await Promise.resolve();
}

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(async () => json({}));
  vi.stubGlobal('fetch', fetchMock);
  clearSession();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('live polling', () => {
  it('live_poll_sends_background_header', async () => {
    vi.useFakeTimers();
    const { doc } = fakeDoc();
    const live = createLive(
      async () => {
        await getSummary({ background: true });
      },
      { doc, win: fakeWin() }
    );
    await settle();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/metrics/summary');
    expect(new Headers(init?.headers).get('x-aio-background')).toBe('1');
    live.stop();
  });

  it('live_poll_ticks_every_interval_while_visible', async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => {});
    const live = createLive(tick, { doc: fakeDoc().doc, win: fakeWin() });
    expect(tick).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(tick).toHaveBeenCalledTimes(4);
    live.stop();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(tick).toHaveBeenCalledTimes(4);
  });

  it('live_poll_stops_when_hidden', async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => {});
    const d = fakeDoc();
    const live = createLive(tick, { doc: d.doc, win: fakeWin() });
    expect(tick).toHaveBeenCalledTimes(1);
    d.set('hidden');
    await vi.advanceTimersByTimeAsync(60_000);
    expect(tick).toHaveBeenCalledTimes(1);
    d.set('visible');
    expect(tick).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick).toHaveBeenCalledTimes(3);
    live.stop();
  });

  it('live_poll_waits_when_created_hidden', async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => {});
    const d = fakeDoc('hidden');
    const live = createLive(tick, { doc: d.doc, win: fakeWin() });
    await vi.advanceTimersByTimeAsync(30_000);
    expect(tick).not.toHaveBeenCalled();
    d.set('visible');
    expect(tick).toHaveBeenCalledTimes(1);
    live.stop();
  });

  it('live_poll_pauses_after_15_min_idle', async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => {});
    const d = fakeDoc();
    const live = createLive(tick, { doc: d.doc, win: fakeWin() });
    expect(live.paused).toBe(false);
    await vi.advanceTimersByTimeAsync(899_000);
    expect(live.paused).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(live.paused).toBe(true);
    const atPause = tick.mock.calls.length;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(tick).toHaveBeenCalledTimes(atPause);
    // Becoming visible again does not restart a paused poll; only resume() does.
    d.set('hidden');
    d.set('visible');
    expect(tick).toHaveBeenCalledTimes(atPause);
    live.resume();
    expect(live.paused).toBe(false);
    expect(tick).toHaveBeenCalledTimes(atPause + 1);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick).toHaveBeenCalledTimes(atPause + 2);
    live.stop();
  });

  it('live_poll_activity_resets_idle', async () => {
    vi.useFakeTimers();
    const win = fakeWin();
    const live = createLive(async () => {}, { doc: fakeDoc().doc, win });
    for (const type of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
      await vi.advanceTimersByTimeAsync(800_000);
      win.dispatchEvent(new Event(type));
    }
    await vi.advanceTimersByTimeAsync(800_000);
    expect(live.paused).toBe(false);
    await vi.advanceTimersByTimeAsync(100_000);
    expect(live.paused).toBe(true);
    live.stop();
  });

  it('live_poll_survives_a_failing_tick_and_skips_overlap', async () => {
    vi.useFakeTimers();
    let release: () => void = () => {};
    const tick = vi
      .fn<() => Promise<void>>()
      .mockImplementationOnce(() => Promise.reject(new Error('offline')))
      .mockImplementationOnce(() => new Promise<void>((r) => (release = r)))
      .mockImplementation(async () => {});
    const live = createLive(tick, { doc: fakeDoc().doc, win: fakeWin() });
    await vi.advanceTimersByTimeAsync(10_000); // second tick starts and hangs
    await vi.advanceTimersByTimeAsync(10_000); // skipped: still in flight
    expect(tick).toHaveBeenCalledTimes(2);
    release();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick).toHaveBeenCalledTimes(3);
    live.stop();
  });
  it('live_poll_recovers_from_a_hung_tick_after_twenty_seconds', async () => {
    vi.useFakeTimers();
    const tick = vi
      .fn<() => Promise<void>>()
      .mockImplementationOnce(() => new Promise<void>(() => {})) // never settles
      .mockImplementation(async () => {});
    const live = createLive(tick, { doc: fakeDoc().doc, win: fakeWin() });
    await vi.advanceTimersByTimeAsync(10_000); // skipped: still in flight
    expect(tick).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(10_000); // 20 s: the guard clears it; the next due tick runs
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick.mock.calls.length).toBeGreaterThanOrEqual(2);
    live.stop();
  });

  it('live_poll_survives_a_sync_throw_or_non_promise_tick', async () => {
    vi.useFakeTimers();
    const tick = vi
      .fn<() => Promise<void>>()
      .mockImplementationOnce(() => {
        throw new Error('sync boom');
      })
      .mockImplementationOnce(() => undefined as unknown as Promise<void>)
      .mockImplementation(async () => {});
    const live = createLive(tick, { doc: fakeDoc().doc, win: fakeWin() });
    expect(tick).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(tick).toHaveBeenCalledTimes(3);
    live.stop();
  });
});

describe('observe api', () => {
  it('builds query strings', async () => {
    await getSeries(['host.cpu.total', 'host.net.'], '24h');
    await getEvents({ limit: 8 });
    await putRetention({ raw_h: 24, m1_d: 7, h1_d: 90 });
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls[0]).toBe('/api/metrics/series?keys=host.cpu.total%2Chost.net.&range=24h');
    expect(urls[1]).toBe('/api/events?limit=8');
    expect(urls[2]).toBe('/api/settings/metrics');
    expect(fetchMock.mock.calls[2][1]?.method).toBe('PUT');
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('x-aio-background')).toBeNull();
  });
});

describe('format', () => {
  it('format_bytes_and_durations', () => {
    expect(bytes(512)).toBe('512 B');
    expect(bytes(1536)).toBe('1.5 KB');
    expect(bytes(5.1 * 1024 ** 3)).toBe('5.1 GB');
    expect(bytes(160 * 1024 ** 3)).toBe('160 GB');
    expect(bytesOf(5.1 * 1024 ** 3, 8 * 1024 ** 3)).toBe('5.1 / 8 GB');
    expect(rate(4.2 * 1024 ** 2)).toBe('4.2 MB/s');
    expect(pct(23.2)).toBe('23 %');
    expect(pct(4.25)).toBe('4.3 %');
    expect(duration(23 * 86_400)).toBe('23 days');
    expect(duration(86_400)).toBe('1 day');
    expect(duration(19 * 30.44 * 86_400)).toBe('~19 mo');
    expect(duration(5 * 3600)).toBe('5 h');
    expect(duration(120)).toBe('2 min');
    expect(ago(1000, 1030)).toBe('just now');
    expect(ago(0, 300)).toBe('5 min ago');
    expect(ago(0, 7200)).toBe('2 h ago');
    expect(ago(0, 90_000)).toBe('1 day ago');
    expect(ago(0, 3 * 86_400)).toBe('3 days ago');
  });
});

describe('format carry and guards', () => {
  it('format_carries_to_the_next_unit_when_rounding_reaches_it', () => {
    expect(bytes(1023.6 * 1024)).toBe('1 MB');
    expect(bytes(1023.4 * 1024)).toBe('1,023 KB');
    expect(bytes(1023.96)).toBe('1 KB');
    expect(rate(1023.6 * 1024)).toBe('1 MB/s');
    expect(bytesOf(512 * 1024 ** 2, 1023.7 * 1024 ** 2)).toBe('0.5 / 1 GB');
    expect(duration(3599)).toBe('1 h');
    expect(duration(3570)).toBe('1 h');
    expect(duration(86_399)).toBe('1 day');
    expect(duration(59.4 * 86_400)).toBe('59 days');
    expect(duration(59.6 * 86_400)).toBe('~2 mo');
  });

  it('format_guards_non_finite_input', () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(bytes(bad)).toBe('—');
      expect(rate(bad)).toBe('—');
      expect(pct(bad)).toBe('—');
      expect(duration(bad)).toBe('—');
      expect(ago(bad, 100)).toBe('—');
      expect(byUnit(bad, 'pct')).toBe('—');
      expect(bytesOf(bad, 8)).toBe('—');
      expect(bytesOf(1, bad)).toBe('—');
    }
    expect(bytesOf(0, 0)).toBe('0 / 0 B');
  });
});

describe('components', () => {
  it('metric_tile_renders_value_and_sparkline_without_style', () => {
    const { container, getByText } = render(MetricTile, {
      icon: 'memory',
      label: 'CPU',
      value: '23 %',
      sub: 'load 0.84 · 1.02 · 0.97',
      spark: [1, 2, null, 4]
    });
    expect(getByText('CPU')).toBeInTheDocument();
    expect(getByText('23 %')).toBeInTheDocument();
    expect(container.querySelector('svg')).not.toBeNull();
    expect(container.innerHTML).not.toContain('style=');
  });

  it('metric_tile_label_wraps_instead_of_overflowing', () => {
    const { getByText } = render(MetricTile, { icon: 'memory', label: 'A very long label '.repeat(8), value: '1' });
    const label = getByText(/A very long label/);
    expect(label.tagName).toBe('SPAN');
    expect(label).toHaveClass('label-text');
  });

  it('range_seg_is_a_radiogroup', async () => {
    const { getByRole, getAllByRole, container } = render(RangeSeg, { value: '24h' });
    expect(getByRole('radiogroup')).toBeInTheDocument();
    const radios = getAllByRole('radio');
    expect(radios.map((r) => r.textContent?.trim())).toEqual(['1h', '24h', '7d', '30d']);
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    radios[2].click();
    flushSync();
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
    expect(container.innerHTML).not.toContain('style=');
  });

  it('live_paused_shows_info_note_and_resumes', () => {
    vi.useFakeTimers();
    const resume = vi.fn();
    const live = { paused: true, resume, stop: vi.fn() };
    const { getByRole, queryByRole, container } = render(LivePaused, { live });
    expect(getByRole('status')).toHaveTextContent('Live updates paused. Click to resume.');
    expect(queryByRole('alert')).toBeNull();
    getByRole('button').click();
    expect(resume).toHaveBeenCalled();
    expect(container.innerHTML).not.toContain('style=');
  });

  it('live_paused_hidden_while_live', () => {
    const live = { paused: false, resume: vi.fn(), stop: vi.fn() };
    const { queryByRole } = render(LivePaused, { live });
    expect(queryByRole('status')).toBeNull();
  });
});
