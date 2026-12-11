import { render } from '@testing-library/svelte';
import { flushSync } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import AreaChart from './AreaChart.svelte';
import Sparkline from './Sparkline.svelte';
import { areaPath, chartWidth, linePath, scaleMax, stats, type Point } from './chart.ts';

const pts = (vals: (number | null)[]): Point[] => vals.map((v, i) => [i * 10, v, v]);

afterEach(() => vi.unstubAllGlobals());

describe('chart geometry', () => {
  it('area_path_breaks_on_null', () => {
    const p = pts([10, 20, null, null, null, 30, 40]);
    const line = linePath(p, 600, 100, 100);
    // Two runs, each starting with its own move-to.
    expect(line.match(/M/g)).toHaveLength(2);
    expect(line).toBe('M0,90.4L100,80.8M500,71.2L600,61.6');
    const area = areaPath(p, 600, 100, 100);
    // Each run closes to the baseline on its own: never across the gap.
    expect(area).toBe('M0,90.4L100,80.8L100,100L0,100ZM500,71.2L600,61.6L600,100L500,100Z');
  });

  it('line_bridges_the_guard_cadence_gaps', () => {
    // The resource guard samples every third grid step: two nulls between each value.
    const p = pts([10, null, null, 20, null, null, 30]);
    expect(linePath(p, 600, 100, 100).match(/M/g)).toHaveLength(1);
    expect(linePath(p, 600, 100, 100)).toBe('M0,90.4L300,80.8L600,71.2');
  });

  it('line_still_breaks_on_a_gap_of_three_or_more_nulls', () => {
    const p = pts([10, null, null, null, 20]);
    expect(linePath(p, 400, 100, 100).match(/M/g)).toHaveLength(2);
    // Trailing nulls draw nothing extra.
    expect(linePath(pts([10, 20, null, null, null]), 400, 100, 100).match(/M/g)).toHaveLength(1);
  });

  it('area_path_handles_degenerate_input', () => {
    expect(areaPath([], 600, 100, 100)).toBe('');
    expect(areaPath(pts([null, null]), 600, 100, 100)).toBe('');
    expect(linePath(pts([5]), 600, 100, 100)).toBe('M0,95.2');
    expect(areaPath(pts([5]), 600, 100, 0)).not.toContain('NaN');
    // Values above the scale are clamped to the top.
    expect(linePath(pts([200, 0]), 100, 100, 100)).toBe('M0,4L100,100');
  });

  it('chart_width_rule', () => {
    expect(chartWidth(0)).toBe(600);
    expect(chartWidth(320.4)).toBe(320);
    expect(chartWidth(559)).toBe(559);
    expect(chartWidth(560)).toBe(600);
    expect(chartWidth(1200)).toBe(600);
  });

  it('scale_and_stats', () => {
    expect(scaleMax([pts([10, 20])], 'pct')).toBe(100);
    expect(scaleMax([pts([10, 20])], 'bytes')).toBeCloseTo(23);
    expect(scaleMax([pts([null, 0])], 'bps')).toBe(1);
    expect(stats(pts([10, null, 20, 30]))).toEqual({ min: 10, avg: 20, max: 30 });
    expect(stats(pts([null]))).toBeNull();
  });
});

describe('AreaChart', () => {
  const series = [
    { label: 'CPU %', tone: 'accent' as const, points: pts([10, 20, null, 30]) },
    { label: 'Memory %', tone: 'alt' as const, points: pts([50, 60, 70, 80]) }
  ];

  it('chart_uses_real_width_below_560', () => {
    let fire: (w: number) => void = () => {};
    class FakeRO {
      constructor(cb: ResizeObserverCallback) {
        fire = (w) => cb([{ contentRect: { width: w } } as ResizeObserverEntry], this as unknown as ResizeObserver);
      }
      observe() {}
      unobserve() {}
      disconnect() {}
    }
    vi.stubGlobal('ResizeObserver', FakeRO);
    const { container } = render(AreaChart, { series, unit: 'pct' });
    const svg = () => container.querySelector('svg')!;
    expect(svg().getAttribute('viewBox')).toBe('0 0 600 180');
    fire(320);
    flushSync();
    expect(svg().getAttribute('viewBox')).toBe('0 0 320 180');
    fire(900);
    flushSync();
    expect(svg().getAttribute('viewBox')).toBe('0 0 600 180');
  });

  it('chart_works_without_resize_observer', () => {
    vi.stubGlobal('ResizeObserver', undefined);
    const { container } = render(AreaChart, { series, unit: 'pct', height: 120 });
    expect(container.querySelector('svg')!.getAttribute('viewBox')).toBe('0 0 600 120');
  });

  it('chart_has_aria_summary', () => {
    const { container } = render(AreaChart, { series, unit: 'pct' });
    const svg = container.querySelector('svg')!;
    expect(svg.getAttribute('role')).toBe('img');
    const label = svg.getAttribute('aria-label');
    expect(label).toBe('CPU %: min 10 %, avg 20 %, max 30 %; Memory %: min 50 %, avg 65 %, max 80 %');
    expect(svg.querySelector('title')?.textContent).toBe(label);
    // One line and one area per series; the tone is a class, never a colour.
    expect(svg.querySelectorAll('path.line')).toHaveLength(2);
    expect(svg.querySelector('path.line.accent')).not.toBeNull();
    expect(svg.querySelector('path.line.alt')).not.toBeNull();
    expect(container.innerHTML).not.toContain('style=');
  });

  it('chart_band_draws_max_range', () => {
    const { container } = render(AreaChart, { series: [series[0]], unit: 'pct', band: true });
    expect(container.querySelectorAll('path.band')).toHaveLength(1);
  });

  it('chart_says_no_data_when_empty', () => {
    const { container } = render(AreaChart, {
      series: [{ label: 'CPU %', tone: 'accent' as const, points: pts([null, null]) }],
      unit: 'pct'
    });
    expect(container.querySelector('svg')!.getAttribute('aria-label')).toBe('CPU %: no data');
  });
});

describe('Sparkline', () => {
  it('sparkline_renders_no_inline_style', () => {
    const { container } = render(Sparkline, { values: [1, 3, null, 2, 5], label: 'CPU, last hour' });
    const svg = container.querySelector('svg')!;
    expect(svg.getAttribute('aria-label')).toBe('CPU, last hour');
    expect(svg.querySelectorAll('path')).not.toHaveLength(0);
    expect(container.innerHTML).not.toContain('style=');
    expect(container.querySelector('[style]')).toBeNull();
  });
});
